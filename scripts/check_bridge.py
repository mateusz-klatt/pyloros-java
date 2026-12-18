#!/usr/bin/env python3
"""Check a release build of the JNI bridge on Linux or macOS.

The bridge may export only JNI_OnLoad, must find libpyloros next to itself and may
depend only on libpyloros and the system C library. It must not contain the source path.
native/cmake/verify_windows_bridge.cmake does the same job on Windows.
"""

import argparse
from pathlib import Path
import re
import subprocess
import sys

from natives_jars import binary_platform

# On aarch64, glibc keeps the stack protector's guard value in the dynamic loader.
LINUX_LIBRARIES = {
    "linux-x86_64": {"libpyloros.so", "libc.so.6"},
    "linux-aarch64": {"libpyloros.so", "libc.so.6", "ld-linux-aarch64.so.1"},
}
MACOS_LIBRARIES = {"@rpath/libpyloros.dylib", "/usr/lib/libSystem.B.dylib"}


def require(what: str, actual: list[str], expected: set[str]) -> None:
    if len(actual) != len(set(actual)) or set(actual) != expected:
        raise ValueError(f"{what}: found {sorted(actual)}, expected {sorted(expected)}")


def check_linux(platform: str | None, symbols: str, dynamic: str) -> None:
    """Check `nm -D --defined-only` and `readelf -dW`. The platform comes from the ELF header."""
    if platform not in LINUX_LIBRARIES:
        raise ValueError(f"Not a shared library for a supported Linux platform (found: {platform})")
    exports = [line.split()[-1].split("@")[0] for line in symbols.splitlines() if line.strip()]
    require("Exports", exports, {"JNI_OnLoad"})
    require("Libraries", re.findall(r"\(NEEDED\).*\[(.*)\]", dynamic), LINUX_LIBRARIES[platform])
    require("Search paths", re.findall(r"\((?:RPATH|RUNPATH)\).*\[(.*)\]", dynamic), {"$ORIGIN"})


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
            check_linux(binary_platform(content), run("nm", "-D", "--defined-only", str(bridge)),
                        run("readelf", "-dW", str(bridge)))
        else:
            raise ValueError(f"Unsupported platform: {sys.platform}")
        check_source_path(content, Path(__file__).resolve().parent.parent)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"JNI bridge: {error}")
    print(f"Verified {bridge.name}")


if __name__ == "__main__":
    main()
