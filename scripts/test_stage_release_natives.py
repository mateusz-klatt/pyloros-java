import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from core_libraries import CORE_PLATFORMS
from natives_jars import DIGESTS, PLATFORMS, THIRD_PARTY
from test_core_libraries import pack
from test_natives_jars import write_input

SCRIPTS = Path(__file__).resolve().parent
FILES = ("collect_core_libraries.sh", "stage_release_natives.sh", "core_libraries.py", "natives_jars.py")


@unittest.skipIf(os.name == "nt", "the scripts run on Linux")
class StageReleaseNativesTest(unittest.TestCase):
    """Runs both scripts in a copy of the repository. A stub replaces gh."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "repo"
        for folder in (self.repo / "scripts", self.repo / "native", self.root / "bin", self.root / "release"):
            folder.mkdir(parents=True)
        for name in FILES:
            shutil.copy(SCRIPTS / name, self.repo / "scripts" / name)
        for name in ("LICENSE", "NOTICE"):
            shutil.copy(SCRIPTS.parent / name, self.repo / name)
        source = self.root / "source"
        write_input(source)

        pins = ""
        self.digests = {}
        for platform, (library, bridge) in PLATFORMS.items():
            folder = f"libpyloros_1.1.1_{CORE_PLATFORMS[platform]}"
            name = folder + (".zip" if "windows" in platform else ".tar.gz")
            data = pack(name, [(f"{folder}/{member}", (source / platform / member).read_bytes())
                               for member in (library, THIRD_PARTY)])
            (self.root / "release" / name).write_bytes(data)
            pins += f"{hashlib.sha256(data).hexdigest()}  {name}\n"
            target = self.root / "bridges" / platform / bridge
            target.parent.mkdir(parents=True)
            shutil.copy(source / platform / bridge, target)
            self.digests[f"{platform}/{bridge}"] = hashlib.sha256(target.read_bytes()).hexdigest()
        (self.repo / "native/core-release.sha256").write_text(pins)

        gh = self.root / "bin/gh"
        gh.write_text('#!/bin/sh\n[ "$1 $2 $3" = "release download v1.1.1" ] || exit 9\n'
                      f'for last; do :; done\ncp "{self.root}/release/"* "$last/"\n')
        gh.chmod(0o755)

    def run_script(self) -> subprocess.CompletedProcess:
        lines = "".join(f"{digest}  {name}\n" for name, digest in self.digests.items())
        return subprocess.run(
            ["bash", str(self.repo / "scripts/stage_release_natives.sh"), str(self.root / "bridges"),
             str(self.root / "core")],
            env={**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "BRIDGE_DIGESTS": lines},
            capture_output=True, text=True, check=False)

    def refuse(self) -> None:
        self.assertNotEqual(self.run_script().returncode, 0)
        self.assertFalse((self.repo / "build").exists())

    def test_bridges_and_released_libraries_are_staged(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        staged = self.repo / "build/natives"
        self.assertEqual({path.name for path in staged.iterdir()}, {"main", *PLATFORMS})
        digests = (staged / "main" / DIGESTS).read_text()
        for name, digest in self.digests.items():
            self.assertIn(f"{name.split('/')[0]}.bridge={digest}\n", digests)

    def test_changed_bridge_is_refused(self):
        with (self.root / "bridges/windows-x86_64/pyloros_jni.dll").open("ab") as file:
            file.write(b"changed")
        self.refuse()

    def test_empty_or_missing_digest_is_refused(self):
        name = "macos-aarch64/libpyloros_jni.dylib"
        self.digests[name] = ""
        self.refuse()
        del self.digests[name]
        self.refuse()

    def test_missing_and_extra_files_are_refused(self):
        extra = self.root / "bridges/linux-x86_64/extra"
        extra.write_bytes(b"data")
        self.refuse()
        extra.unlink()
        (self.root / "bridges/linux-x86_64/libpyloros_jni.so").unlink()
        self.refuse()

    def test_linked_file_is_refused(self):
        bridge = self.root / "bridges/linux-x86_64/libpyloros_jni.so"
        bridge.rename(self.root / "elsewhere")
        bridge.symlink_to(self.root / "elsewhere")
        self.refuse()

    def test_changed_core_archive_is_refused(self):
        with next((self.root / "release").glob("*windows*")).open("ab") as file:
            file.write(b"changed")
        self.refuse()


if __name__ == "__main__":
    unittest.main()
