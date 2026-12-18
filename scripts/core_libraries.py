#!/usr/bin/env python3
"""Take the signed libpyloros files from the archives of a core release.

Every archive must match its pinned SHA-256. The output holds one folder per platform with
the library and THIRD_PARTY_NOTICES.md. Add the JNI bridge to each folder, then run
natives_jars.py stage.
"""

import argparse
import hashlib
import io
from pathlib import Path
import re
import sys
import tarfile
import zipfile

from natives_jars import PLATFORMS, THIRD_PARTY, check_library

# Platform names in the core release.
CORE_PLATFORMS = {
    "linux-x86_64": "linux_amd64",
    "linux-aarch64": "linux_arm64",
    "macos-aarch64": "darwin_arm64",
    "macos-x86_64": "darwin_amd64",
    "windows-x86_64": "windows_amd64",
}


def read_pins(text: str) -> dict[str, tuple[str, str]]:
    """Read `sha256sum` lines for the five archives of one version, as {platform: (name, digest)}."""
    digests = {}
    versions = set()
    for line in text.splitlines():
        match = re.fullmatch(
            r"([0-9a-f]{64})  (libpyloros_(\d+\.\d+\.\d+)_([a-z]+_[a-z0-9]+)\.(?:tar\.gz|zip))", line)
        if match is None or match[4] in digests:
            raise ValueError(f"Unexpected line in the pinned digests: {line!r}")
        digests[match[4]] = (match[2], match[1])
        versions.add(match[3])
    if set(digests) != set(CORE_PLATFORMS.values()) or len(versions) != 1:
        raise ValueError("Expected the digests of five archives of one core release")
    return {platform: digests[core] for platform, core in CORE_PLATFORMS.items()}


def read_members(name: str, data: bytes, wanted: list[str]) -> list[bytes]:
    """Read regular files from an archive. Nothing is unpacked to disk."""
    folder = re.sub(r"\.(tar\.gz|zip)$", "", name)
    paths = [f"{folder}/{member}" for member in wanted]
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            found = [[entry for entry in archive.infolist() if entry.filename == path] for path in paths]
            contents = [archive.read(entries[0]) for entries in found if len(entries) == 1]
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            found = [[entry for entry in archive if entry.name == path and entry.isfile()] for path in paths]
            files = [archive.extractfile(entries[0]) for entries in found if len(entries) == 1]
            contents = [file.read() for file in files if file is not None]
    if len(contents) != len(wanted):
        raise ValueError(f"{name} must contain {' and '.join(paths)} exactly once")
    return contents


def collect(archives: Path, pins: str, output: Path) -> None:
    files = {}
    for platform, (name, digest) in read_pins(pins).items():
        data = (archives / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"{name} does not match its pinned SHA-256")
        library = PLATFORMS[platform][0]
        content, notices = read_members(name, data, [library, THIRD_PARTY])
        check_library(content, platform, library)
        files[output / platform / library] = content
        files[output / platform / THIRD_PARTY] = notices
    output.mkdir(parents=True)  # Fails if it exists, so that no old file can stay.
    for path, content in files.items():
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(content)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("archives", type=Path, help="folder with the downloaded archives")
    parser.add_argument("pins", type=Path, help="pinned digests in sha256sum format")
    parser.add_argument("output", type=Path, help="new folder for the libraries")
    args = parser.parse_args(argv)
    try:
        collect(args.archives, args.pins.read_text(encoding="ascii"), args.output)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Core libraries: {error}")


if __name__ == "__main__":
    main()
