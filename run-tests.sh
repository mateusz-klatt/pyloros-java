#!/bin/sh
# Builds the libpyloros test double and the JNI bridge, compiles the binding
# and runs the contract test against them. Local only; no network access.
set -eu
cd "$(dirname "$0")"
: "${JAVA_HOME:?set JAVA_HOME to a JDK 17 or later}"
case "$(uname -s)" in
  Darwin) LIB=libpyloros.dylib; JNI=libpyloros_jni.dylib ;;
  Linux)  LIB=libpyloros.so;    JNI=libpyloros_jni.so ;;
  *) echo "unsupported host" >&2; exit 2 ;;
esac
echo "3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e  native/include/pyloros/pyloros.h" \
  | shasum -a 256 -c - >/dev/null || { echo "pyloros.h differs from the frozen ABI 1.0 header" >&2; exit 1; }
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Debug >/dev/null
cmake --build build/native >/dev/null
chmod go-w build/native build/native/$LIB build/native/$JNI
rm -rf build/classes build/test-classes
"$JAVA_HOME/bin/javac" --release 17 -Xlint:all -Werror -d build/classes $(find src/main/java -name '*.java')
"$JAVA_HOME/bin/javac" --release 17 -Xlint:all -Werror -cp build/classes -d build/test-classes $(find src/test/java -name '*.java')
CP=build/classes:build/test-classes
"$JAVA_HOME/bin/java" -cp "$CP" pyloros.it.MockContractTest build/native $LIB $JNI
for v in 0x00020000 0x00000005; do
  PYLOROS_MOCK_ABI=$v "$JAVA_HOME/bin/java" -cp "$CP" pyloros.it.MockContractTest build/native $LIB $JNI --expect-abi-reject
done
