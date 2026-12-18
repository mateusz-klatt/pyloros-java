#!/usr/bin/env bash
# Downloads the core release pinned in native/core-release.sha256, checks the archives and
# writes the signed libraries to a new folder. Needs gh with GH_TOKEN.
set -euo pipefail
output="${1:?usage: collect_core_libraries.sh OUTPUT}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
pins="$repo/native/core-release.sha256"
version="$(sed -nE '1s/^[0-9a-f]{64}  libpyloros_([0-9]+\.[0-9]+\.[0-9]+)_.*/\1/p' "$pins")"
test -n "$version" || { echo "No core version in $pins" >&2; exit 1; }
archives="$(mktemp -d)"
trap 'rm -rf -- "$archives"' EXIT
gh release download "v$version" --repo mateusz-klatt/pyloros --pattern 'libpyloros_*' --dir "$archives"
python3 -B "$repo/scripts/core_libraries.py" "$archives" "$pins" "$output"
