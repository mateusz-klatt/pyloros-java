#!/bin/sh
# Runs the contract test with the native bridge and test double built with
# ASan+UBSan. Run ./run-tests.sh first (it compiles the Java classes).
# macOS: the ASan runtime is injected with DYLD_INSERT_LIBRARIES; set it via
# env after any SIP-protected launcher (nice, sh), which would strip it.
set -eu
cd "$(dirname "$0")"
: "${JAVA_HOME:?set JAVA_HOME to a JDK 17 or later}"
cmake -S native -B build/asan -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
  -DCMAKE_SHARED_LINKER_FLAGS="-fsanitize=address,undefined" >/dev/null
cmake --build build/asan >/dev/null
chmod go-w build/asan build/asan/*.dylib build/asan/*.so 2>/dev/null || true
OPTS="detect_leaks=0:abort_on_error=1:handle_segv=0:allow_user_segv_handler=1"
CP=build/classes:build/test-classes
case "$(uname -s)" in
  Darwin)
    RT="$(clang -print-resource-dir)/lib/darwin/libclang_rt.asan_osx_dynamic.dylib"
    exec env DYLD_INSERT_LIBRARIES="$RT" ASAN_OPTIONS="$OPTS" UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
      "$JAVA_HOME/bin/java" -cp "$CP" pyloros.it.MockContractTest build/asan libpyloros.dylib libpyloros_jni.dylib ;;
  Linux)
    RT="$(cc -print-file-name=libasan.so)"
    exec env LD_PRELOAD="$RT" ASAN_OPTIONS="$OPTS" UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
      "$JAVA_HOME/bin/java" -cp "$CP" pyloros.it.MockContractTest build/asan libpyloros.so libpyloros_jni.so ;;
esac
