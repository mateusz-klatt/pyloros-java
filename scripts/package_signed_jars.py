#!/usr/bin/env python3
"""Add detached OpenPGP signatures to verified, already signed JARs without rebuilding them.

The caller verifies the jarsigner identity, payloads and artifact digests before
requesting approval. This step only needs an isolated GNUPGHOME and a passphrase.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import upload_central_bundle as central


def read_pom(path: Path, version: str) -> bytes:
    central.require_regular_file(path, "Release POM")
    data = path.read_bytes()
    project = ET.fromstring(data)
    ns = "{http://maven.apache.org/POM/4.0.0}"
    coordinates = {
        "groupId": central.GROUP_PATH.replace("/", "."),
        "artifactId": central.ARTIFACT_ID,
        "version": version,
    }
    for field, expected in coordinates.items():
        values = [child.text for child in project.findall(ns + field)]
        if project.tag != ns + "project" or values != [expected]:
            raise ValueError(f"Unexpected POM {field}")
    return data


def copy_inputs(signed: Path, pom: Path, output: Path, version: str) -> list[Path]:
    names = central.expected_release_files(version)
    if version.upper().endswith("-SNAPSHOT") or ".." in version:
        raise ValueError("Expected a release version")
    jars = {name for name in names if name.endswith(".jar")}
    if signed.is_symlink() or not signed.is_dir() or {p.name for p in signed.iterdir()} != jars:
        raise ValueError("Expected exactly the signed release JARs")
    artifacts = []
    for name in names:
        if name.endswith(".asc"):
            continue
        dest = output / name
        if name.endswith(".pom"):
            dest.write_bytes(read_pom(pom, version))
        else:
            source = signed / name
            central.require_regular_file(source, "Signed JAR")
            dest.write_bytes(source.read_bytes())
            with zipfile.ZipFile(dest) as jar:
                entries = jar.namelist()
                if len(entries) != len(set(entries)):
                    raise ValueError(f"Duplicate entries in {name}")
                for member in ("META-INF/MANIFEST.MF", "META-INF/PYLOROS.SF", "META-INF/PYLOROS.RSA"):
                    if member not in entries or not jar.getinfo(member).file_size:
                        raise ValueError(f"Missing signature metadata in {name}")
        artifacts.append(dest)
    return artifacts


def run_gpg(home: Path, arguments: list[str], stdin: bytes = b"") -> bytes:
    # Never pass the runner's credentials to GnuPG or its agent.
    result = subprocess.run(
        ["gpg", "--no-options", "--batch", "--no-tty", "--disable-dirmngr",
         "--no-auto-key-retrieve", "--no-auto-key-import", *arguments],
        env={"GNUPGHOME": str(home), "PATH": os.environ["PATH"], "LC_ALL": "C"},
        input=stdin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=True,
    )
    return result.stdout


def check_issuer(status: bytes, fingerprint: str) -> None:
    # GnuPG VALIDSIG names the signing subkey first and its primary key last.
    issuers = []
    for line in status.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != b"[GNUPG:]":
            continue
        if fields[1] in (b"EXPKEYSIG", b"EXPSIG", b"REVKEYSIG", b"BADSIG", b"ERRSIG"):
            raise ValueError("GPG rejected the signature or signing key")
        if fields[1] == b"VALIDSIG":
            if len(fields) not in (11, 12):
                raise ValueError("Malformed GPG signature status")
            issuers.append(fields[11] if len(fields) == 12 else fields[2])
    if issuers != [fingerprint.encode("ascii")]:
        raise ValueError("Expected one GPG signature from the requested primary key")


def sign(artifact: Path, home: Path, fingerprint: str, passphrase: bytes) -> None:
    signature = artifact.with_suffix(artifact.suffix + ".asc")
    run_gpg(home, [
        "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--local-user", fingerprint,
        "--armor", "--detach-sign", "--output", str(signature), "--", str(artifact),
    ], passphrase + b"\n")
    status = run_gpg(home, ["--status-fd", "1", "--verify", str(signature), str(artifact)])
    check_issuer(status, fingerprint)


def write_bundle(directory: Path, version: str) -> None:
    bundle = directory / "central-publishing" / "central-bundle.zip"
    bundle.parent.mkdir()
    prefix = f"{central.GROUP_PATH}/{central.ARTIFACT_ID}/{version}/"
    with zipfile.ZipFile(bundle, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in central.expected_release_files(version):
            data = (directory / name).read_bytes()
            archive.writestr(prefix + name, data)
            if not name.endswith(".asc"):
                for suffix, algorithm in central.CHECKSUM_ALGORITHMS.items():
                    digest = hashlib.new(algorithm, data, usedforsecurity=False).hexdigest()
                    archive.writestr(prefix + name + suffix, digest)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--signed", type=Path, required=True)
    parser.add_argument("--pom", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--fingerprint", required=True, help="Primary OpenPGP key fingerprint")
    args = parser.parse_args()
    fingerprint = args.fingerprint.upper()
    if not re.fullmatch(r"[A-F0-9]{40}(?:[A-F0-9]{24})?", fingerprint):
        raise ValueError("Expected a full OpenPGP fingerprint")
    home = Path(os.environ.get("GNUPGHOME", ""))
    if not home.is_absolute() or home.is_symlink() or not home.is_dir() or home.stat().st_mode & 0o077:
        raise ValueError("GNUPGHOME must be a private absolute directory")
    passphrase = os.environ.pop("MAVEN_GPG_PASSPHRASE", "").encode()
    if not passphrase or b"\n" in passphrase or b"\r" in passphrase:
        raise ValueError("Expected a single-line MAVEN_GPG_PASSPHRASE")
    if args.target.exists() or args.target.is_symlink():
        raise ValueError("Release target must not already exist")
    with tempfile.TemporaryDirectory(dir=args.target.parent, prefix=".maven-release-") as tmp:
        output = Path(tmp)
        artifacts = copy_inputs(args.signed, args.pom, output, args.version)
        for artifact in artifacts:
            sign(artifact, home, fingerprint, passphrase)
        write_bundle(output, args.version)
        output.rename(args.target)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ET.ParseError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        sys.exit(f"Release packaging failed: {exc}")
