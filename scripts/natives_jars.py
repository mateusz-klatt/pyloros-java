#!/usr/bin/env python3
"""Lay out and verify the natives-<platform> JARs.

stage:  copy <input>/<platform>/{library, bridge, THIRD_PARTY_NOTICES.md} into one tree
        per JAR and record the SHA-256 of both libraries for the main JAR.
verify: compare the libraries in the built JARs with the digests in the main JAR, and with
        --core also compare libpyloros with the files from the core release.

Both commands need every platform. Run stage after signing: a signature changes the digest.
"""

import argparse
import hashlib
from pathlib import Path
import shutil
import struct
import sys
import zipfile

PACKAGE = "ie/klatt/pyloros"
DIGESTS = f"{PACKAGE}/natives.properties"
THIRD_PARTY = "THIRD_PARTY_NOTICES.md"
# Platform names match BundledNatives.platform.
PLATFORMS = {
    "linux-x86_64": ("libpyloros.so", "libpyloros_jni.so"),
    "linux-aarch64": ("libpyloros.so", "libpyloros_jni.so"),
    "macos-aarch64": ("libpyloros.dylib", "libpyloros_jni.dylib"),
    "macos-x86_64": ("libpyloros.dylib", "libpyloros_jni.dylib"),
    "windows-x86_64": ("pyloros.dll", "pyloros_jni.dll"),
}


def binary_platform(data: bytes) -> str | None:
    """Platform of a 64-bit shared library, read from its header, or None."""
    try:
        if data[:6] == b"\x7fELF\x02\x01":
            kind, machine = struct.unpack_from("<HH", data, 16)
            return {62: "linux-x86_64", 183: "linux-aarch64"}.get(machine) if kind == 3 else None
        if data[:4] == b"\xcf\xfa\xed\xfe":
            cpu, _, kind = struct.unpack_from("<III", data, 4)
            return {0x0100000C: "macos-aarch64", 0x01000007: "macos-x86_64"}.get(cpu) if kind in (6, 8) else None
        if data[:2] == b"MZ":
            header = struct.unpack_from("<I", data, 0x3C)[0]
            machine = struct.unpack_from("<H", data, header + 4)[0]
            flags = struct.unpack_from("<H", data, header + 22)[0]
            is_dll = data[header:header + 4] == b"PE\0\0" and flags & 0x2000
            return "windows-x86_64" if is_dll and machine == 0x8664 else None
    except struct.error:
        pass
    return None


def check_library(data: bytes, platform: str, name: str) -> str:
    """Return the SHA-256 of a library built for this platform."""
    found = binary_platform(data)
    if found != platform:
        raise ValueError(f"{platform}/{name} is not a shared library for this platform (found: {found})")
    return hashlib.sha256(data).hexdigest()


def stage(source: Path, output: Path, repo: Path) -> None:
    if {path.name for path in source.iterdir()} != set(PLATFORMS):
        raise ValueError(f"Expected exactly these platforms: {', '.join(PLATFORMS)}")
    digests = []
    files: dict[Path, bytes] = {}
    for platform, libraries in PLATFORMS.items():
        folder = source / platform
        if {path.name for path in folder.iterdir()} != {*libraries, THIRD_PARTY}:
            raise ValueError(f"{platform} must contain only {', '.join(libraries)} and {THIRD_PARTY}")
        if any(path.is_symlink() or not path.is_file() for path in folder.iterdir()):
            raise ValueError(f"{platform} contains something other than regular files")
        for kind, name in zip(("library", "bridge"), libraries):
            data = (folder / name).read_bytes()
            digests.append(f"{platform}.{kind}={check_library(data, platform, name)}\n")
            files[Path(platform, PACKAGE, "natives", platform, name)] = data
        files[Path(platform, "META-INF", THIRD_PARTY)] = (folder / THIRD_PARTY).read_bytes()
        for notice in ("LICENSE", "NOTICE"):
            files[Path(platform, "META-INF", notice)] = (repo / notice).read_bytes()
    files[Path("main", DIGESTS)] = "".join(digests).encode("ascii")

    if output.exists():
        shutil.rmtree(output)
    for path, data in files.items():
        (output / path).parent.mkdir(parents=True, exist_ok=True)
        (output / path).write_bytes(data)


def require_unique_entries(jar: zipfile.ZipFile) -> None:
    """Two entries with one name could be read differently by Java and by this script."""
    names = jar.namelist()
    if len(names) != len(set(names)):
        raise ValueError(f"Repeated entries in {Path(jar.filename or '').name}")


def verify(target: Path, name: str, repo: Path, core: Path | None = None) -> None:
    with zipfile.ZipFile(target / f"{name}.jar") as jar:
        require_unique_entries(jar)
        lines = jar.read(DIGESTS).decode("ascii").splitlines()
        if any(entry.startswith(f"{PACKAGE}/natives/") for entry in jar.namelist()):
            raise ValueError("The main JAR contains native libraries")
    expected = dict(line.split("=", 1) for line in lines)
    actual = {}
    for platform, libraries in PLATFORMS.items():
        with zipfile.ZipFile(target / f"{name}-natives-{platform}.jar") as jar:
            require_unique_entries(jar)
            folder = f"{PACKAGE}/natives/{platform}/"
            entries = {entry for entry in jar.namelist() if not entry.endswith("/")}
            wanted = {folder + library for library in libraries}
            notices = {f"META-INF/{notice}" for notice in ("LICENSE", "NOTICE", THIRD_PARTY)}
            # Maven adds the manifest and its own descriptor.
            extra = {entry for entry in entries - wanted - notices
                     if entry != "META-INF/MANIFEST.MF" and not entry.startswith("META-INF/maven/")}
            if not wanted | notices <= entries or extra:
                raise ValueError(f"Unexpected contents of the {platform} JAR: {sorted(entries)}")
            for notice in ("LICENSE", "NOTICE"):
                if jar.read(f"META-INF/{notice}") != (repo / notice).read_bytes():
                    raise ValueError(f"{notice} differs in the {platform} JAR")
            if core is not None and jar.read(folder + libraries[0]) != (core / platform / libraries[0]).read_bytes():
                raise ValueError(f"{libraries[0]} in the {platform} JAR differs from the core release")
            for kind, library in zip(("library", "bridge"), libraries):
                actual[f"{platform}.{kind}"] = check_library(jar.read(folder + library), platform, library)
    if len(lines) != len(expected) or expected != actual:
        raise ValueError("The digests in the main JAR do not match the native libraries")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    stage_command = commands.add_parser("stage")
    stage_command.add_argument("input", type=Path)
    stage_command.add_argument("output", type=Path)
    verify_command = commands.add_parser("verify")
    verify_command.add_argument("target", type=Path)
    verify_command.add_argument("name", help="artifact name with version, for example pyloros-0.2.0")
    verify_command.add_argument("--core", type=Path, help="output of core_libraries.py")
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parent.parent
    try:
        if args.command == "stage":
            stage(args.input, args.output, repo)
        else:
            verify(args.target, args.name, repo, args.core)
    except (KeyError, OSError, ValueError, zipfile.BadZipFile) as error:
        sys.exit(f"natives JARs: {error}")


if __name__ == "__main__":
    main()
