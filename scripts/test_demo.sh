#!/usr/bin/env bash
# Isolate demo keys and keep transient prompts out of build logs.
set -euo pipefail
umask 077
work=$(mktemp -d "$HOME/pyloros-ci.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work/tmp"
mkdir "$TMPDIR"

expect_demo() {
    local expected=$1 message=$2 rc=0
    shift 2
    run_demo "$@" > "$work/result" 2>&1 || rc=$?
    if [[ $rc != "$expected" ]] || ! grep -Fq -- "$message" "$work/result"; then
        printf 'Expected "%s" with exit %s, got exit %s.\n' "$message" "$expected" "$rc" >&2
        exit 1
    fi
    if compgen -G "$TMPDIR/pyloros-demo-*" >/dev/null; then
        echo 'Temporary simulation data remained after the demo exited.' >&2
        exit 1
    fi
    printf 'PASS "%s" (exit %s)\n' "$message" "$rc"
}

digest() {
    sha256sum "$1" | cut -d' ' -f1
}
bad=$(printf '%064d' 0)

cmake -S native -B build/real -DCMAKE_BUILD_TYPE=Release \
    -DPYLOROS_REAL_LIBRARY="$PWD/build/core/libpyloros.so"
cmake --build build/real
install -m 500 build/real/libpyloros{,_jni}.so "$work"
mvn -B -ntp verify -Preal-lib -Dpyloros.nativeDir="$work"

# Compile the standalone example against the packaged SDK, without installing it.
mkdir "$work/classes"
mapfile -d '' -t sources < <(find examples/src/main/java -name '*.java' -print0)
javac --release 17 -Xlint:all -Werror -cp 'target/*' -d "$work/classes" "${sources[@]}"
run_demo() {
    timeout 90s java -Djava.io.tmpdir="$TMPDIR" -cp "target/*:$work/classes" \
        ie.klatt.pyloros.example.PylorosConsoleDemo --demo --library-dir "$work" \
        --library-sha256 "$1" --bridge-sha256 "$2" --demo-scenario "$3"
}

lib=$(digest "$work/libpyloros.so")
bridge=$(digest "$work/libpyloros_jni.so")
expect_demo 10 'Native library verification failed' "$bad" "$bridge" verified
expect_demo 10 'Native library verification failed' "$lib" "$bad" verified
expect_demo 0 'VERIFIED: keyIndex=1 profile=PIV_P256' "$lib" "$bridge" verified
expect_demo 2 'REJECTED:' "$lib" "$bridge" rejected
expect_demo 2 'NOT_VERIFIED:' "$lib" "$bridge" not-verified
expect_demo 3 'CANCELLED:' "$lib" "$bridge" cancel
expect_demo 4 'TIMEOUT:' "$lib" "$bridge" timeout
