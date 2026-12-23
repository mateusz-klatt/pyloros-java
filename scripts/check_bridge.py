#!/usr/bin/env python3
"""Check a release build of the JNI bridge on Linux or macOS.

The bridge may export only JNI_OnLoad, must find libpyloros next to itself and may
depend only on libpyloros and the system C library. On Linux the system must look up all
functions when it loads the bridge. The bridge must not contain the source path.
native/cmake/verify_windows_bridge.cmake does the same job on Windows.
"""

import argparse
from pathlib import Path
import re
import subprocess
import sys

from natives_jars import binary_platform

# On aarch64, glibc keeps the stack protector's guard value in the dynamic loader.
LINUX_LOADER = "ld-linux-aarch64.so.1"
LINUX_LIBRARIES = {
    "linux-x86_64": {"libpyloros.so", "libc.so.6"},
    "linux-aarch64": {"libpyloros.so", "libc.so.6", LINUX_LOADER},
}
AARCH64_LOADER_SYMBOLS = {"__stack_chk_guard"}
MACOS_LIBRARIES = {"@rpath/libpyloros.dylib", "/usr/lib/libSystem.B.dylib"}

DYNSYM_UND_RE = re.compile(
    r"^\s*\d+:\s+[0-9a-fA-F]+\s+\S+\s+\S+\s+\S+\s+\S+(?:\s+\[[^\]]+\])?\s+UND\s+([^\s@]+)(?:@+\S+\s+\((\d+)\))?\s*$"
)
VERNEED_FILE_RE = re.compile(r"^\s*(?:0x)?[0-9a-fA-F]+:\s+Version:\s+\d+\s+File:\s+(\S+)\s+Cnt:\s+\d+\s*$")
VERNEED_ENTRY_RE = re.compile(r"^\s*(?:0x)?[0-9a-fA-F]+:\s+Name:\s+\S+\s+Flags:\s+.+?\s+Version:\s+(\d+)\s*$")


def require(what: str, actual: list[str], expected: set[str]) -> None:
    if len(actual) != len(set(actual)) or set(actual) != expected:
        raise ValueError(f"{what}: found {sorted(actual)}, expected {sorted(expected)}")


def parse_versioned_undefined_symbols(version_syms: str) -> tuple[dict[int, str], list[tuple[str, int | None]]]:
    """Parse `.dynsym` undefined symbols and `.gnu.version_r` from `readelf -VW --dyn-syms`."""
    section: str | None = None
    saw_dynsym = False
    saw_verneed = False
    current_file: str | None = None
    version_files: dict[int, str] = {}
    undefined: list[tuple[str, int | None]] = []

    for line in version_syms.splitlines():
        if line.startswith("Symbol table '.dynsym'"):
            section = "dynsym"
            saw_dynsym = True
            current_file = None
            continue
        if line.startswith("Version needs section '.gnu.version_r'"):
            section = "verneed"
            saw_verneed = True
            current_file = None
            continue
        if line.startswith("Symbol table ") or line.startswith("Version "):
            section = None
            current_file = None
            continue

        if section == "dynsym":
            match = DYNSYM_UND_RE.match(line)
            if match:
                ver_id = int(match.group(2)) if match.group(2) is not None else None
                undefined.append((match.group(1), ver_id))
        elif section == "verneed":
            file_match = VERNEED_FILE_RE.match(line)
            if file_match:
                current_file = file_match.group(1)
                continue
            entry_match = VERNEED_ENTRY_RE.match(line)
            if entry_match:
                if current_file is None:
                    raise ValueError(f"Malformed .gnu.version_r entry without File header: {line.strip()}")
                version_files[int(entry_match.group(1))] = current_file

    if not saw_dynsym or not saw_verneed:
        raise ValueError("Missing .dynsym or .gnu.version_r section in readelf -VW --dyn-syms output")
    return version_files, undefined


def check_linux(
    platform: str | None,
    symbols: str,
    dynamic: str,
    version_syms: str | None = None,
) -> None:
    """Check `nm -D --defined-only`, `readelf -dW`, and `readelf -VW --dyn-syms`."""
    if platform not in LINUX_LIBRARIES:
        raise ValueError(f"Not a shared library for a supported Linux platform (found: {platform})")
    exports = [line.split()[-1].split("@")[0] for line in symbols.splitlines() if line.strip()]
    require("Exports", exports, {"JNI_OnLoad"})
    require("Libraries", re.findall(r"\(NEEDED\).*\[(.*)\]", dynamic), LINUX_LIBRARIES[platform])
    require("Search paths", re.findall(r"\((?:RPATH|RUNPATH)\).*\[(.*)\]", dynamic), {"$ORIGIN"})
    if not re.search(r"\(FLAGS_1\).*\bNOW\b", dynamic):
        raise ValueError("Functions are looked up only at their first call (-z now is missing)")

    if version_syms is None:
        if platform == "linux-aarch64":
            raise ValueError("Loader symbols check requires readelf -VW --dyn-syms output")
        return

    version_files, undefined = parse_versioned_undefined_symbols(version_syms)
    unexpected_verneed = set(version_files.values()) - LINUX_LIBRARIES[platform]
    if unexpected_verneed:
        raise ValueError(f"Unexpected .gnu.version_r libraries: {sorted(unexpected_verneed)}")

    for sym_name, ver_id in undefined:
        if ver_id is not None and ver_id not in version_files:
            raise ValueError(f"Undefined symbol {sym_name!r} references unknown version index ({ver_id})")

    if platform == "linux-aarch64":
        loader_ver_ids = {ver_id for ver_id, lib in version_files.items() if lib == LINUX_LOADER}
        if not loader_ver_ids:
            raise ValueError(f"Expected {LINUX_LOADER} in .gnu.version_r for linux-aarch64")
        loader_symbols = [
            sym_name for sym_name, ver_id in undefined if ver_id in loader_ver_ids
        ]
        require("Loader symbols", loader_symbols, AARCH64_LOADER_SYMBOLS)


def check_macos(symbols: str, load_commands: str) -> None:
    """Check `nm -gU` and `otool -l`."""
    exports = [line.split()[-1] for line in symbols.splitlines() if line.strip()]
    require("Exports", exports, {"_JNI_OnLoad"})
    libraries = []
    search_paths = []
    for command in load_commands.split("Load command ")[1:]:
        kind = re.search(r"^\s*cmd (\S+)", command, re.MULTILINE)
        value = re.search(r"^\s*(?:name|path) (.+) \(offset \d+\)", command, re.MULTILINE)
        if kind is None:
            raise ValueError("Unexpected otool output")
        if kind[1].startswith("LC_LOAD") and "DYLIB" in kind[1] or kind[1] == "LC_REEXPORT_DYLIB":
            libraries.append(value[1] if value else "")
        elif kind[1] == "LC_RPATH":
            search_paths.append(value[1] if value else "")
    require("Libraries", libraries, MACOS_LIBRARIES)
    require("Search paths", search_paths, {"@loader_path"})


def check_source_path(content: bytes, source: Path) -> None:
    if str(source).encode() in content:
        raise ValueError(f"The bridge contains the source path {source}")


def run(*command: str) -> str:
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("bridge", type=Path)
    bridge = parser.parse_args().bridge
    try:
        content = bridge.read_bytes()
        if sys.platform == "darwin":
            check_macos(run("nm", "-gU", str(bridge)), run("otool", "-l", str(bridge)))
        elif sys.platform == "linux":
            check_linux(
                binary_platform(content),
                run("nm", "-D", "--defined-only", str(bridge)),
                run("readelf", "-dW", str(bridge)),
                run("readelf", "-VW", "--dyn-syms", str(bridge)),
            )
        else:
            raise ValueError(f"Unsupported platform: {sys.platform}")
        check_source_path(content, Path(__file__).resolve().parent.parent)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"JNI bridge: {error}")
    print(f"Verified {bridge.name}")


if __name__ == "__main__":
    main()
