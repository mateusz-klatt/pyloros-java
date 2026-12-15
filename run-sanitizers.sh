#!/bin/sh
# Runs the JUnit contract tests with the bridge and the test double built with
# ASan+UBSan. On macOS the ASan runtime is injected into the forked test JVM
# with DYLD_INSERT_LIBRARIES; it is set by env, after any SIP-protected
# launcher (nice, sh) that would strip it: see native/asan-jvm/bin/java.
set -eu
cd "$(dirname "$0")"
: "${JAVA_HOME:?set JAVA_HOME to a JDK 17 or later}"
MVN="${MVN:-mvn}"
cmake -S native -B build/asan -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
  -DCMAKE_SHARED_LINKER_FLAGS="-fsanitize=address,undefined" >/dev/null
cmake --build build/asan >/dev/null
chmod go-w build build/asan build/asan/*.dylib build/asan/*.so 2>/dev/null || true
OPTS="detect_leaks=0:abort_on_error=1:handle_segv=0:allow_user_segv_handler=1"
case "$(uname -s)" in
  Darwin) RT="$(clang -print-resource-dir)/lib/darwin/libclang_rt.asan_osx_dynamic.dylib" ;;
  Linux)  RT="$(cc -print-file-name=libasan.so)" ;;
  *) echo "unsupported host" >&2; exit 2 ;;
esac
exec "$MVN" -B test -Dpyloros.nativeDir="$PWD/build/asan" \
  -Dpyloros.asanRuntime="$RT" -Dpyloros.asanOptions="$OPTS" "$@"
