#!/usr/bin/env bash
# Puts the signed core libraries and the JNI bridges where the Maven profile "natives" reads
# them. BRIDGES holds <platform>/<bridge file>. BRIDGE_DIGESTS has one `sha256sum` line per
# bridge, taken from the jobs that built or signed them.
set -euo pipefail
bridges="${1:?usage: stage_release_natives.sh BRIDGES CORE}"
core="${2:?usage: stage_release_natives.sh BRIDGES CORE}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
expected="linux-aarch64/libpyloros_jni.so
linux-x86_64/libpyloros_jni.so
macos-aarch64/libpyloros_jni.dylib
macos-x86_64/libpyloros_jni.dylib
windows-x86_64/pyloros_jni.dll"

digests="${BRIDGE_DIGESTS:?}"
digests="${digests%$'\n'}" # YAML blocks end with a newline.
# An empty digest would make a line that sha256sum skips, so the format is checked first.
names="$(sed -nE 's/^[0-9a-f]{64}  (.*)$/\1/p' <<<"$digests" | LC_ALL=C sort)"
found="$(cd "$bridges" && find . ! -type d | sed 's|^\./||' | LC_ALL=C sort)"
if [[ "$names" != "$expected" || "$found" != "$expected" || -n "$(find "$bridges" -type l)" ]]; then
  echo "Expected one digest and one regular file for each of the five bridges" >&2
  exit 1
fi
(cd "$bridges" && shasum -a 256 --check --strict <<<"$digests")

bash "$repo/scripts/collect_core_libraries.sh" "$core"
input="$(mktemp -d)"
trap 'rm -rf -- "$input"' EXIT
cp -R "$core/." "$input/"
while IFS= read -r name; do cp "$bridges/$name" "$input/$name"; done <<<"$expected"
python3 -B "$repo/scripts/natives_jars.py" stage "$input" "$repo/build/natives"
