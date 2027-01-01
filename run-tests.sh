#!/bin/sh
# Builds the libpyloros test double and the JNI bridge, then runs the Maven
# build with the JUnit contract tests against them.
set -eu
cd "$(dirname "$0")"
: "${JAVA_HOME:?set JAVA_HOME to a JDK 17 or later}"
MVN="${MVN:-mvn}"
echo "3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e  native/include/pyloros/pyloros.h" \
  | shasum -a 256 -c - >/dev/null || { echo "pyloros.h differs from the frozen ABI 1.0 header" >&2; exit 1; }
coverage=OFF
if [ "${PYLOROS_COVERAGE:-0}" = 1 ]; then
  coverage=ON
fi
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Debug -DPYLOROS_COVERAGE="$coverage" >/dev/null
cmake --build build/native >/dev/null
chmod go-w build build/native build/native/*.dylib build/native/*.so 2>/dev/null || true
if [ "$coverage" = ON ]; then
  # A repeated run must measure only this invocation of the tests.
  find build/native -name 'pyloros_jni.c.gcda' -type f -delete
fi
# -q also hides the names of the methods that miss the coverage rule, so their logger stays on.
"$MVN" -B -q verify -Dorg.slf4j.simpleLogger.log.org.jacoco.maven=warn \
  -Dpyloros.nativeDir="$PWD/build/native" "$@"
if [ "$coverage" = ON ]; then
  # Every line and branch of pyloros_jni.c. What no test can reach is marked there, with the reason.
  gcovr --root . --filter native/jni/ --print-summary --sonarqube build/native-coverage.xml \
    --fail-under-line 100 --fail-under-branch 100 build/native
fi
