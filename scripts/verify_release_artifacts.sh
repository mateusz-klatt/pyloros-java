#!/usr/bin/env bash
set -euo pipefail

verify_signatures=0
natives=0
for arg in "$@"; do
  case "$arg" in
    --verify-signatures)
      verify_signatures=1
      ;;
    --natives)
      natives=1
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

python3 -IB - "$repo_root" "$verify_signatures" "$natives" <<'PY'
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

repo = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(repo / "scripts"))
from natives_jars import check_metadata

verify_sigs = sys.argv[2] == "1"
with_natives = sys.argv[3] == "1"

pom_root = ET.parse(repo / "pom.xml").getroot()
ns = {"m": "http://maven.apache.org/POM/4.0.0"}
artifact_id = pom_root.findtext("m:artifactId", namespaces=ns)
version = pom_root.findtext("m:version", namespaces=ns)
if not artifact_id or not version:
    raise SystemExit("Failed to read artifactId/version from pom.xml")

target = repo / "target"
base = f"{artifact_id}-{version}"
client = "ie/klatt/pyloros/RemoteClient"
required_entries = {
    target / f"{base}.jar": [f"{client}.class"],
    target / f"{base}-sources.jar": [f"{client}.java"],
    target / f"{base}-javadoc.jar": ["index.html", f"{client}.html"],
}
jars = list(required_entries)
if with_natives:
    platforms = ("linux-x86_64", "linux-aarch64", "macos-aarch64", "macos-x86_64", "windows-x86_64")
    jars += [target / f"{base}-natives-{platform}.jar" for platform in platforms]
    unexpected = set(target.glob(f"{artifact_id}-*.jar")) - set(jars)
    if unexpected:
        raise SystemExit(f"Unexpected release JARs: {sorted(path.name for path in unexpected)}")

required_notices = {
    "META-INF/LICENSE": (repo / "LICENSE").read_bytes(),
    "META-INF/NOTICE": (repo / "NOTICE").read_bytes(),
}
third_party = repo / "THIRD_PARTY_NOTICES.md"
if third_party.is_file():
    required_notices["META-INF/THIRD_PARTY_NOTICES.md"] = third_party.read_bytes()

signature_states = set()
for jar_path in jars:
    if not jar_path.is_file() or jar_path.stat().st_size == 0:
        raise SystemExit(f"Missing or empty release JAR: {jar_path}")
    with zipfile.ZipFile(jar_path, "r") as zf:
        names = zf.namelist()
        if not names:
            raise SystemExit(f"Release JAR has no entries: {jar_path}")
        try:
            signature_states.add(check_metadata(zf))
        except ValueError as error:
            raise SystemExit(str(error)) from None
        for entry in names:
            if (
                entry.startswith("ie/klatt/pyloros/example/")
                or "Demo" in entry
                or "Simulation" in entry
            ):
                raise SystemExit(f"Example/simulation entry leaked into {jar_path.name}: {entry}")
        for member in required_entries.get(jar_path, ()):
            if member not in names or not zf.read(member).strip():
                raise SystemExit(f"Missing or empty {member} in {jar_path.name}")
        for notice_member, expected_bytes in required_notices.items():
            if notice_member not in names:
                raise SystemExit(f"{notice_member} missing from {jar_path.name}")
            if zf.read(notice_member) != expected_bytes:
                raise SystemExit(f"{notice_member} differs from repo file in {jar_path.name}")
    print(f"Verified JAR contents: {jar_path.name}")

if len(signature_states) > 1:
    raise SystemExit("Mixed signed and unsigned JARs")

if verify_sigs:
    signed_files = [target / f"{base}.pom", *jars]
    for artifact in signed_files:
        sig = pathlib.Path(f"{artifact}.asc")
        if not artifact.is_file() or artifact.stat().st_size == 0:
            raise SystemExit(f"Missing or empty signed artifact: {artifact}")
        if not sig.is_file() or sig.stat().st_size == 0:
            raise SystemExit(f"Missing or empty detached GPG signature: {sig}")
        subprocess.run(
            ["gpg", "--batch", "--no-tty", "--verify", str(sig), str(artifact)],
            check=True,
        )
        print(f"Verified GPG signature: {sig.name}")
PY
