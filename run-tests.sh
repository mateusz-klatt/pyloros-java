#!/bin/sh
# Builds the libpyloros test double and the JNI bridge, then runs the Maven
# build with the JUnit contract tests against them. Local only.
set -eu
cd "$(dirname "$0")"
: "${JAVA_HOME:?set JAVA_HOME to a JDK 17 or later}"
MVN="${MVN:-mvn}"
echo "3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e  native/include/pyloros/pyloros.h" \
  | shasum -a 256 -c - >/dev/null || { echo "pyloros.h differs from the frozen ABI 1.0 header" >&2; exit 1; }
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Debug >/dev/null
cmake --build build/native >/dev/null
chmod go-w build build/native build/native/*.dylib build/native/*.so 2>/dev/null || true
"$MVN" -B -q verify -Dpyloros.nativeDir="$PWD/build/native" "$@"
