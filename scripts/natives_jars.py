#!/usr/bin/env python3
"""Lay out and verify the natives-<platform> JARs.

stage:  copy <input>/<platform>/{library, bridge, THIRD_PARTY_NOTICES.md} into one tree
        per JAR and record the SHA-256 of both libraries for the main JAR.
verify: compare the libraries in the built JARs with the digests in the main JAR, and with
        --core also compare libpyloros with the files from the core release.

Both commands need every platform. Run stage after signing: a signature changes the digest.
"""

import argparse
import base64
import hashlib
from pathlib import Path
import shutil
import struct
import sys
import zipfile

PACKAGE = "ie/klatt/pyloros"
DIGESTS = f"{PACKAGE}/natives.properties"
THIRD_PARTY = "THIRD_PARTY_NOTICES.md"
MANIFEST = "META-INF/MANIFEST.MF"
SIGNATURE = "META-INF/PYLOROS.SF"
BLOCK = "META-INF/PYLOROS.RSA"
MAVEN = "META-INF/maven/ie.klatt.pyloros/pyloros/"
METADATA = {
    MANIFEST, SIGNATURE, BLOCK, "META-INF/LICENSE", "META-INF/NOTICE", f"META-INF/{THIRD_PARTY}",
    MAVEN + "pom.xml", MAVEN + "pom.properties",
}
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


def check_metadata(jar: zipfile.ZipFile) -> bool:
    """Check the layout only. The signing step verifies the signature and the signer's identity."""
    name = Path(jar.filename or "").name
    names = set(jar.namelist())
    if len(names) != len(jar.infolist()):
        raise ValueError(f"Repeated entries in {name}")
    for info in jar.infolist():
        entry = info.filename
        if (entry != info.orig_filename or "\\" in entry
                or any(part in ("", ".", "..") for part in entry.removesuffix("/").split("/"))):
            raise ValueError(f"Unsafe path entry {entry!r} in {name}")
        if entry.upper().startswith("META-INF/") and entry not in METADATA:
            if not (info.is_dir() and MAVEN.startswith(entry) and not info.file_size):
                raise ValueError(f"Unexpected metadata {entry!r} in {name}")

    if not names.intersection({SIGNATURE, BLOCK}):
        return False
    if not {MANIFEST, SIGNATURE, BLOCK} <= names or not jar.read(BLOCK).strip():
        raise ValueError(f"Incomplete signature metadata in {name}")
    manifest, signature = jar.read(MANIFEST), jar.read(SIGNATURE)
    header = signature.replace(b"\r\n", b"\n").split(b"\n\n", 1)[0].splitlines()
    digest = b"SHA-256-Digest-Manifest: " + base64.b64encode(hashlib.sha256(manifest).digest())
    if (manifest.splitlines()[:1] != [b"Manifest-Version: 1.0"] or header[:1] != [b"Signature-Version: 1.0"]
            or [line for line in header if line.startswith(b"SHA-256-Digest-Manifest:")] != [digest]):
        raise ValueError(f"Invalid signature metadata in {name}")
    # jarsigner folds long names across continuation lines. Every payload needs one section in each file.
    payload = sorted(entry.encode() for entry in names - {MANIFEST, SIGNATURE, BLOCK} if not entry.endswith("/"))
    for data in (manifest, signature):
        lines = data.replace(b"\r\n", b"\n").replace(b"\n ", b"").splitlines()
        if sorted(line[6:] for line in lines if line.startswith(b"Name: ")) != payload:
            raise ValueError(f"Signature entries do not match the contents of {name}")
    return True


def verify(target: Path, name: str, repo: Path, core: Path | None = None) -> None:
    with zipfile.ZipFile(target / f"{name}.jar") as jar:
        signed = check_metadata(jar)
        lines = jar.read(DIGESTS).decode("ascii").splitlines()
        if any(entry.startswith(f"{PACKAGE}/natives/") for entry in jar.namelist()):
            raise ValueError("The main JAR contains native libraries")
    expected = dict(line.split("=", 1) for line in lines)
    actual = {}
    for platform, libraries in PLATFORMS.items():
        with zipfile.ZipFile(target / f"{name}-natives-{platform}.jar") as jar:
            if check_metadata(jar) != signed:
                raise ValueError("Mixed signed and unsigned JARs")
            folder = f"{PACKAGE}/natives/{platform}/"
            entries = {entry for entry in jar.namelist() if not entry.endswith("/")}
            wanted = {folder + library for library in libraries}
            notices = {f"META-INF/{notice}" for notice in ("LICENSE", "NOTICE", THIRD_PARTY)}
            extra = entries - wanted - METADATA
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
