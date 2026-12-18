"""Sign Windows PE files with the pinned ssign build in one Certum session."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_manifest(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in text.splitlines():
        digest, separator, name = line.partition("  ")
        if not separator or len(digest) != 64 or not name or name in entries or Path(name).name != name:
            raise ValueError(f"Invalid SHA-256 manifest line: {line!r}")
        entries[name] = digest
    if not entries:
        raise ValueError("Empty SHA-256 manifest")
    return entries


def manifest(directory: Path) -> str:
    return "".join(f"{sha256_file(path)}  {path.name}\n" for path in sorted(directory.iterdir()))


def verify_files(directory: Path, expected: dict[str, str]) -> list[Path]:
    """Require exactly the expected regular files with the expected content."""
    files = sorted(directory.iterdir())
    if {path.name for path in files} != set(expected):
        raise ValueError(f"Unexpected files to sign: {[path.name for path in files]}")
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Not a regular file: {path.name}")
        if sha256_file(path) != expected[path.name]:
            raise ValueError(f"SHA-256 mismatch: {path.name}")
    return files


def sign(signer: Path, files: list[Path], environment: dict[str, str]) -> None:
    if not environment.get("CERTUM_EMAIL") or not environment.get("CERTUM_OTP"):
        raise ValueError("The release environment has no Certum credentials (CERTUM_EMAIL, CERTUM_OTP)")
    signer.chmod(0o700)
    with tempfile.TemporaryDirectory(prefix="certum-signing-") as runtime:
        (Path(runtime) / "ssign").mkdir(mode=0o700)
        child = {key: environment.get(key, "") for key in ("CERTUM_EMAIL", "CERTUM_OTP", "HOME", "PATH")}
        child["XDG_RUNTIME_DIR"] = runtime
        # One call for all files: a one-time code works only once. The output is
        # dropped so that a signer error cannot print account details.
        result = subprocess.run(
            [str(signer), *map(str, files)],
            env=child,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=600,
        )
    if result.returncode != 0:
        raise ValueError("Windows signing failed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--signer-sha256", required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--manifest", required=True, help="SHA-256 lines for exactly the files to sign")
    args = parser.parse_args(argv)
    try:
        if args.signer.is_symlink() or sha256_file(args.signer) != args.signer_sha256:
            raise ValueError("The signer does not match its build digest")
        before = parse_manifest(args.manifest)
        sign(args.signer.resolve(), verify_files(args.directory.resolve(), before), dict(os.environ))
        after = parse_manifest(manifest(args.directory))
        if after.keys() != before.keys() or any(after[name] == before[name] for name in before):
            raise ValueError("The signer left a file unsigned")
    except subprocess.TimeoutExpired:
        sys.exit("Windows signing deadline exceeded")
    except (OSError, ValueError) as error:
        sys.exit(str(error))
    sys.stdout.write(manifest(args.directory))
    return 0


if __name__ == "__main__":
    sys.exit(main())
