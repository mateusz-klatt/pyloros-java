import base64
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import warnings
import zipfile

sys.path.insert(0, str(Path(__file__).parent))
import natives_jars

NAME = "pyloros-0.0.0"


def fake_library(platform: str, text: str) -> bytes:
    """A header that names the platform, followed by unique content. Not loadable."""
    if platform.startswith("linux-"):
        machine = 62 if platform.endswith("x86_64") else 183
        header = b"\x7fELF\x02\x01".ljust(16, b"\0") + struct.pack("<HH", 3, machine)
    elif platform.startswith("macos-"):
        cpu = 0x01000007 if platform.endswith("x86_64") else 0x0100000C
        header = struct.pack("<IIII", 0xFEEDFACF, cpu, 0, 6)
    else:
        header = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
        header += struct.pack("<H", 0x8664).ljust(18, b"\0") + struct.pack("<H", 0x2000)
    return header + text.encode()


def write_input(root: Path) -> None:
    for platform, libraries in natives_jars.PLATFORMS.items():
        folder = root / platform
        folder.mkdir(parents=True)
        for name in libraries:
            (folder / name).write_bytes(fake_library(platform, name))
        (folder / natives_jars.THIRD_PARTY).write_text("OpenSSL\n")


def add_metadata(path: Path) -> None:
    """Model the layout only. The cryptographic verifier uses real signed JARs."""
    with zipfile.ZipFile(path, "a") as jar:
        sections = b"".join(b"Name: " + name.encode() + b"\r\n\r\n"
                            for name in jar.namelist() if not name.endswith("/"))
        manifest = b"Manifest-Version: 1.0\r\n\r\n" + sections
        digest = base64.b64encode(hashlib.sha256(manifest).digest())
        jar.writestr(natives_jars.MANIFEST, manifest)
        jar.writestr(natives_jars.SIGNATURE,
                     b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: " + digest + b"\r\n\r\n" + sections)
        jar.writestr(natives_jars.BLOCK, b"opaque test block")


class NativesJarsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.input = self.root / "input"
        self.staged = self.root / "staged"
        self.target = self.root / "target"
        write_input(self.input)

    def stage(self):
        natives_jars.main(["stage", str(self.input), str(self.staged)])

    def pack(self):
        self.target.mkdir(exist_ok=True)
        for part in self.staged.iterdir():
            suffix = "" if part.name == "main" else f"-natives-{part.name}"
            with zipfile.ZipFile(self.target / f"{NAME}{suffix}.jar", "w") as jar:
                for path in sorted(part.rglob("*")):
                    jar.write(path, path.relative_to(part).as_posix())

    def verify(self):
        natives_jars.main(["verify", str(self.target), NAME])

    def assert_refused(self, message, action):
        with self.assertRaises(SystemExit) as raised:
            action()
        self.assertIn(message, str(raised.exception.code))

    def test_staged_files_pass_verification(self):
        self.stage()
        self.pack()
        self.verify()
        self.stage()  # replaces the previous layout

    def test_library_must_match_the_core_release(self):
        core = self.root / "core"
        write_input(core)
        command = ["verify", str(self.target), NAME, "--core", str(core)]
        self.stage()
        self.pack()
        natives_jars.main(command)
        (core / "macos-aarch64" / "libpyloros.dylib").write_bytes(fake_library("macos-aarch64", "another"))
        self.assert_refused("macos-aarch64 JAR differs from the core release", lambda: natives_jars.main(command))

    def test_signed_jars_still_require_the_exact_core(self):
        self.stage()
        self.pack()
        for path in self.target.glob("*.jar"):
            add_metadata(path)
        command = ["verify", str(self.target), NAME, "--core", str(self.input)]
        natives_jars.main(command)
        (self.input / "linux-aarch64/libpyloros.so").write_bytes(b"changed")
        self.assert_refused("differs from the core release", lambda: natives_jars.main(command))

    def test_refuses_partial_mixed_or_malformed_signatures(self):
        self.stage()
        path = self.target / f"{NAME}.jar"
        self.pack()
        add_metadata(path)
        self.assert_refused("Mixed signed and unsigned", self.verify)
        with zipfile.ZipFile(path, "a") as jar:
            jar.writestr("unlisted.class", b"x")
        self.assert_refused("Signature entries do not match", self.verify)
        for entries in (
            {natives_jars.SIGNATURE: b"alone"},
            {natives_jars.BLOCK: b"alone"},
            {natives_jars.SIGNATURE: b"invalid", natives_jars.BLOCK: b"rsa"},
            {natives_jars.SIGNATURE: b"sf", natives_jars.BLOCK: b""},
        ):
            with self.subTest(entries=entries):
                self.pack()
                with zipfile.ZipFile(path, "a") as jar:
                    jar.writestr(natives_jars.MANIFEST, b"Manifest-Version: 1.0\r\n\r\n")
                    for entry, content in entries.items():
                        jar.writestr(entry, content)
                self.assert_refused("signature metadata", self.verify)

    def test_refuses_other_metadata_even_in_maven_directory(self):
        self.stage()
        for entry in ("META-INF/OTHER.SF", "META-INF/PYLOROS.DSA", "meta-inf/PYLOROS.RSA",
                      "META-INF/PYLOROS.SF/", "META-INF/maven/extra.dll", "META-INF/SIG-OTHER"):
            with self.subTest(entry=entry):
                self.pack()
                path = self.target / f"{NAME}-natives-windows-x86_64.jar"
                with zipfile.ZipFile(path, "a") as jar:
                    jar.writestr(entry, b"extra")
                self.assert_refused("Unexpected metadata", self.verify)

    def test_refuses_missing_platform_and_extra_file(self):
        extra = self.input / "linux-x86_64" / "notes.txt"
        extra.write_text("x")
        self.assert_refused("must contain only", self.stage)
        extra.unlink()
        (self.input / "macos-aarch64").rename(self.root / "elsewhere")
        self.assert_refused("Expected exactly these platforms", self.stage)
        self.assertFalse(self.staged.exists())

    def test_refuses_symbolic_link(self):
        library = self.input / "linux-x86_64" / "libpyloros.so"
        library.rename(self.root / "real.so")
        library.symlink_to(self.root / "real.so")
        self.assert_refused("regular files", self.stage)

    def test_refuses_library_for_another_platform(self):
        for platform, data in {
            "linux-x86_64": fake_library("linux-aarch64", ""),
            "linux-aarch64": fake_library("linux-x86_64", ""),
            "macos-aarch64": fake_library("macos-x86_64", ""),
            "macos-x86_64": b"\xcf\xfa\xed\xfe",
            "windows-x86_64": b"MZ",
        }.items():
            with self.subTest(platform=platform):
                library = self.input / platform / natives_jars.PLATFORMS[platform][0]
                original = library.read_bytes()
                library.write_bytes(data)
                self.assert_refused("is not a shared library", self.stage)
                library.write_bytes(original)

    def test_verify_refuses_changed_library(self):
        self.stage()
        library = self.staged / "linux-x86_64" / natives_jars.PACKAGE / "natives/linux-x86_64/libpyloros.so"
        library.write_bytes(library.read_bytes() + b"changed")
        self.pack()
        self.assert_refused("do not match", self.verify)

    def test_verify_refuses_repeated_entry(self):
        self.stage()
        for suffix, entry in (
            ("", natives_jars.DIGESTS),
            ("-natives-linux-x86_64", f"{natives_jars.PACKAGE}/natives/linux-x86_64/libpyloros.so"),
        ):
            with self.subTest(suffix=suffix):
                self.pack()
                with zipfile.ZipFile(self.target / f"{NAME}{suffix}.jar", "a") as jar, \
                        warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    jar.writestr(entry, jar.read(entry))
                self.assert_refused("Repeated entries", self.verify)

    def test_verify_refuses_extra_entry_and_missing_jar(self):
        self.stage()
        extra = self.staged / "windows-x86_64" / "extra.dll"
        extra.write_bytes(b"MZ")
        self.pack()
        self.assert_refused("Unexpected contents", self.verify)
        (self.target / f"{NAME}-natives-linux-x86_64.jar").unlink()
        self.assert_refused("natives JARs:", self.verify)


if __name__ == "__main__":
    unittest.main()
