#!/usr/bin/env bash
# The gate has no fallback to the simulator. No credentials in arguments or logs.
set -euo pipefail
umask 077
: "${GATE_DIR:?}" "${LIB_SHA:?}" "${JNI_SHA:?}" "${PYLOROS_SERVER_DNS:?}"
: "${PYLOROS_CA_CERT_PEM:?}" "${PYLOROS_CLIENT_CERT_PEM:?}" "${PYLOROS_CLIENT_KEY_PEM:?}"
: "${PYLOROS_PROMPT_RECIPIENT:?}"
case ${TOKEN_PROFILE:?} in
    piv-p256) token_key=${PYLOROS_PIV_PUBLIC_KEY_PEM:?} ;;
    mastercard-cda) token_key=${PYLOROS_MASTERCARD_PUBLIC_KEY_PEM:?} ;;
    *) exit 1 ;;
esac

dns='^[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}[a-zA-Z0-9]$'
[[ "$PYLOROS_SERVER_DNS" =~ $dns ]]
[[ "$PYLOROS_PROMPT_RECIPIENT" =~ ^age1[a-z0-9]{58}$ ]]
port=${PYLOROS_PORT:-8443}
[[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]]
work=$(mktemp -d "$RUNNER_TEMP/pyloros-mtls.XXXXXXXX")
tunnel_pid=
cleanup() {
    if [[ -n $tunnel_pid ]]; then
        kill "$tunnel_pid" 2>/dev/null || true
        wait "$tunnel_pid" || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
printf '%s\n' "$PYLOROS_CA_CERT_PEM" > "$work/ca.pem"
printf '%s\n' "$PYLOROS_CLIENT_CERT_PEM" > "$work/client.pem"
printf '%s\n' "$PYLOROS_CLIENT_KEY_PEM" > "$work/client.key"
printf '%s\n' "$token_key" > "$work/token.pem"
unset token_key PYLOROS_CA_CERT_PEM PYLOROS_CLIENT_CERT_PEM PYLOROS_CLIENT_KEY_PEM \
    PYLOROS_PIV_PUBLIC_KEY_PEM PYLOROS_MASTERCARD_PUBLIC_KEY_PEM

host=$PYLOROS_SERVER_DNS
header="$host:$port"
if [[ -n ${PYLOROS_TUNNEL_HOST:-} ]]; then
    [[ "$PYLOROS_TUNNEL_HOST" =~ $dns ]]
    # Cloudflare Access is optional: Pyloros mTLS, the server identity and a
    # fresh token proof protect every route. Use both credentials or neither;
    # never fall back from a partial pair.
    if [[ -n ${TUNNEL_SERVICE_TOKEN_ID:-} || -n ${TUNNEL_SERVICE_TOKEN_SECRET:-} ]]; then
        : "${TUNNEL_SERVICE_TOKEN_ID:?}" "${TUNNEL_SERVICE_TOKEN_SECRET:?}"
    else
        unset TUNNEL_SERVICE_TOKEN_ID TUNNEL_SERVICE_TOKEN_SECRET
    fi
    host=127.0.0.1
    port=18443
    "$GATE_DIR/cloudflared" access tcp --hostname "$PYLOROS_TUNNEL_HOST" \
        --url "$host:$port" > "$work/tunnel.log" 2>&1 &
    tunnel_pid=$!
    for _ in {1..50}; do
        kill -0 "$tunnel_pid"
        if ss -H -ltnp "src $host:$port" | grep -q "pid=$tunnel_pid,"; then
            break
        fi
        sleep 0.1
    done
    ss -H -ltnp "src $host:$port" | grep -q "pid=$tunnel_pid,"
fi
unset TUNNEL_SERVICE_TOKEN_ID TUNNEL_SERVICE_TOKEN_SECRET
cat > "$work/remote.conf" <<EOF
connect_host = $host
port = $port
server_dns_name = $PYLOROS_SERVER_DNS
host_header = $header
ca_cert = $work/ca.pem
client_cert = $work/client.pem
client_key = $work/client.key
timeout_ms = 60000
EOF

echo "Decrypt the prompt locally and compare with Pyloros Tray before presenting the $TOKEN_PROFILE token."
timeout 75s java -Djava.io.tmpdir="$work" -cp "$GATE_DIR/sdk.jar:$GATE_DIR/classes" \
    ie.klatt.pyloros.example.ReleaseApproval "$GATE_DIR" "$LIB_SHA" "$JNI_SHA" \
    "$work/remote.conf" "$work/token.pem"
