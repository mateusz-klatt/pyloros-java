#!/usr/bin/env bash
# Build the release check separately from the published JAR. No deployment credentials here.
set -euo pipefail
umask 077
case "${1:-}" in
    smoke|live) mode=$1 ;;
    *) exit 2 ;;
esac
: "${PROJECT_VERSION:?}"
cmp native/include/pyloros/pyloros.h build/core-source/include/pyloros/pyloros.h
cmake -S build/core-source -B build/core -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=OFF -DPYLOROS_BUILD_PAM=OFF
cmake --build build/core --target pyloros --parallel 2
cmake -S native -B build/real -DCMAKE_BUILD_TYPE=Release \
    -DPYLOROS_REAL_LIBRARY="$PWD/build/core/libpyloros.so"
cmake --build build/real

jar="target/pyloros-$PROJECT_VERSION.jar"
test -s "$jar"
work=$(mktemp -d "$HOME/pyloros-gate.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
install -m 500 build/real/libpyloros{,_jni}.so "$work"
install -m 400 "$jar" "$work/sdk.jar"
mkdir "$work/classes" "$work/tmp"
lib=$(sha256sum "$work/libpyloros.so" | cut -d' ' -f1)
jni=$(sha256sum "$work/libpyloros_jni.so" | cut -d' ' -f1)
sources=(scripts/ReleaseApproval.java)
if [[ $mode == smoke ]]; then
    sources+=(examples/src/main/java/ie/klatt/pyloros/example/DemoSimulation.java scripts/ReleaseApprovalSmoke.java)
fi
javac --release 17 -Xlint:all -Werror -cp "$work/sdk.jar" -d "$work/classes" "${sources[@]}"
if [[ $mode == live ]]; then
    if [[ -n ${PYLOROS_TUNNEL_HOST:-} ]]; then
        curl --fail --silent --show-error --location --retry 3 --proto '=https' \
            https://github.com/cloudflare/cloudflared/releases/download/2026.12.1/cloudflared-linux-amd64 \
            -o "$work/cloudflared"
        echo "0b11d07d65a43a66da5f9a883a8defe8aa5da0d69b4cfcf461601cd32cbf7657  $work/cloudflared" | sha256sum --check --strict
        chmod 500 "$work/cloudflared"
    fi
    printf 'dir=%s\nlib=%s\njni=%s\n' "$work" "$lib" "$jni" >> "$GITHUB_OUTPUT"
    trap - EXIT
    exit 0
fi
timeout 240s java -Djava.io.tmpdir="$work/tmp" -cp "$work/sdk.jar:$work/classes" \
    ie.klatt.pyloros.example.ReleaseApprovalSmoke "$work" "$lib" "$jni"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    {
        echo '## Pyloros · Maven release gate'
        echo '**Simulation passed** · Linux x64 · Java 17 · JNI · TLS 1.3'
        echo
        echo '| Loopback reader | Release decision |'
        echo '|---|---|'
        echo '| Valid PIV P-256 proof after prompt | Verified |'
        echo '| PIV proof with EMV selected | Blocked |'
        echo '| Missing, duplicate or invalid EMV keys | Blocked before approval |'
        echo '| Operator rejection or untrusted signature | Blocked |'
        echo '| Timeout or local cancellation | Blocked |'
        echo '| Library or JNI checksum mismatch | Blocked before load |'
        echo
        echo 'Synthetic credentials only. No physical reader or Maven Central upload.'
    } >> "$GITHUB_STEP_SUMMARY"
fi
