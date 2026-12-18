import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

from core_libraries import CORE_PLATFORMS, collect, read_pins
from natives_jars import PLATFORMS, THIRD_PARTY
from test_natives_jars import write_input


def pack(name: str, files: list[tuple[str, bytes]], link: bool = False) -> bytes:
    buffer = io.BytesIO()
    if name.endswith(".zip"):
        with zipfile.ZipFile(buffer, "w") as archive:
            for path, content in files:
                archive.writestr(path, content)
    else:
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path, content in files:
                entry = tarfile.TarInfo(path)
                if link:
                    entry.type, entry.linkname = tarfile.SYMTYPE, "elsewhere"
                    content = b""
                entry.size = len(content)
                archive.addfile(entry, io.BytesIO(content))
    return buffer.getvalue()


class CoreLibrariesTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        write_input(self.source)
        self.archives = self.root / "archives"
        self.archives.mkdir()
        self.output = self.root / "output"
        self.files = {}
        for platform, core in CORE_PLATFORMS.items():
            folder = f"libpyloros_1.1.0_{core}"
            library = PLATFORMS[platform][0]
            self.files[platform] = [
                (f"{folder}/{name}", (self.source / platform / name).read_bytes()) for name in (library, THIRD_PARTY)]
            self.write(platform)

    def name(self, platform: str) -> str:
        return f"libpyloros_1.1.0_{CORE_PLATFORMS[platform]}" + (".zip" if "windows" in platform else ".tar.gz")

    def write(self, platform: str, **options) -> None:
        (self.archives / self.name(platform)).write_bytes(pack(self.name(platform), self.files[platform], **options))

    def pins(self) -> str:
        return "".join(f"{hashlib.sha256((self.archives / self.name(platform)).read_bytes()).hexdigest()}"
                       f"  {self.name(platform)}\n" for platform in CORE_PLATFORMS)

    def refuse(self, message: str, pins: str | None = None) -> None:
        with self.assertRaisesRegex(ValueError, message):
            collect(self.archives, self.pins() if pins is None else pins, self.output)
        self.assertFalse(self.output.exists())

    def test_libraries_and_notices_are_collected(self):
        collect(self.archives, self.pins(), self.output)
        for platform, libraries in PLATFORMS.items():
            names = {libraries[0], THIRD_PARTY}
            self.assertEqual({path.name for path in (self.output / platform).iterdir()}, names)
            for name in names:
                self.assertEqual((self.output / platform / name).read_bytes(),
                                 (self.source / platform / name).read_bytes())
        with self.assertRaises(FileExistsError):
            collect(self.archives, self.pins(), self.output)

    def test_changed_archive_is_refused(self):
        pins = self.pins()
        self.files["linux-x86_64"].append(("extra", b"data"))
        self.write("linux-x86_64")
        self.refuse("pinned SHA-256", pins)

    def test_library_for_another_platform_is_refused(self):
        self.files["linux-x86_64"][0] = (self.files["linux-x86_64"][0][0], self.files["linux-aarch64"][0][1])
        self.write("linux-x86_64")
        self.refuse("not a shared library for this platform")

    def test_missing_repeated_and_linked_files_are_refused(self):
        for platform in ("linux-x86_64", "windows-x86_64"):
            original = self.files[platform]
            changes = [original[1:], original[:1]]
            if platform.startswith("linux"):
                changes.append([original[0], *original])  # zipfile warns when it writes a repeated name.
            for change in changes:
                with self.subTest(platform=platform, files=[path for path, _ in change]):
                    self.files[platform] = change
                    self.write(platform)
                    self.refuse("exactly once")
            self.files[platform] = original
            self.write(platform)
        self.write("linux-x86_64", link=True)
        self.refuse("exactly once")

    def test_incomplete_or_mixed_pins_are_refused(self):
        lines = self.pins().splitlines(keepends=True)
        for pins in ("", "".join(lines[1:]), "".join(lines) + lines[0], lines[0].upper() + "".join(lines[1:]),
                     lines[0].replace("1.1.0", "1.1.1") + "".join(lines[1:]),
                     lines[0].replace("libpyloros_", "../libpyloros_") + "".join(lines[1:])):
            with self.subTest(pins=pins), self.assertRaises(ValueError):
                read_pins(pins)


if __name__ == "__main__":
    unittest.main()
