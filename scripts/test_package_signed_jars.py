"""Offline release packaging with a disposable signing subkey."""
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import natives_jars
import package_signed_jars as package
from test_natives_jars import add_metadata, write_input
import upload_central_bundle as central


class PackageSignedJarsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pom = self.root / "pom.xml"
        for name in ("pom.xml", "LICENSE", "NOTICE"):
            (self.root / name).write_bytes((SCRIPTS.parent / name).read_bytes())
        version = ET.parse(self.pom).findtext("{*}version").removesuffix("-SNAPSHOT")
        self.pom.write_bytes(self.pom.read_bytes().replace(
            f"<version>{version}-SNAPSHOT</version>".encode(), f"<version>{version}</version>".encode(), 1))
        self.version = version
        self.signed = self.root / "signed"
        self.signed.mkdir()
        self.target = self.root / "target"
        self.home = self.root / "gpg"
        self.home.mkdir(mode=0o700)
        self.env = {"PATH": os.environ["PATH"], "GNUPGHOME": str(self.home),
                    "MAVEN_GPG_PASSPHRASE": secrets.token_hex(24)}
        self.addCleanup(subprocess.run, ["gpgconf", "--kill", "gpg-agent"],
                        env={"PATH": os.environ["PATH"], "GNUPGHOME": str(self.home)}, check=False)
        self.fingerprint = "A" * 40
        self.base = f"pyloros-{version}"
        self.jar = self.signed / (self.base + ".jar")
        self.expected = central.expected_release_files(version)
        self.core = self.root / "core"
        self.staged = self.root / "staged"
        write_input(self.core)
        natives_jars.stage(self.core, self.staged, self.root)
        for name in self.expected:
            if name.endswith(".jar"):
                self.make_jar(self.signed / name)

    def make_jar(self, path, signed=True):
        # Structural fixtures only. The jarsigner verification runs before packaging.
        part = path.stem.removeprefix(self.base + "-natives-")
        with zipfile.ZipFile(path, "w") as jar:
            if part in natives_jars.PLATFORMS:
                folder = self.staged / part
                for item in sorted(folder.rglob("*")):
                    if item.is_file():
                        jar.write(item, item.relative_to(folder).as_posix())
            else:
                for name in ("LICENSE", "NOTICE"):
                    jar.writestr("META-INF/" + name, (self.root / name).read_bytes())
                client = "ie/klatt/pyloros/RemoteClient"
                if path == self.jar:
                    jar.write(self.staged / "main" / natives_jars.DIGESTS, natives_jars.DIGESTS)
                    jar.writestr(client + ".class", path.name)
                elif path.name.endswith("-sources.jar"):
                    jar.writestr(client + ".java", path.name)
                else:
                    jar.writestr(client + ".html", path.name)
                    jar.writestr("index.html", path.name)
        if signed:
            add_metadata(path)

    def run_package(self, error=None):
        proc = subprocess.run(
            [sys.executable, "-IB", str(SCRIPTS / "package_signed_jars.py"),
             "--version", self.version, "--signed", "signed", "--pom", "pom.xml",
             "--target", "target", "--fingerprint", self.fingerprint],
            env=self.env, cwd=self.root, capture_output=True, text=True, timeout=90,
        )
        self.assertNotIn(self.env["MAVEN_GPG_PASSPHRASE"], proc.stdout + proc.stderr)
        if error is None:
            self.assertEqual(proc.returncode, 0, proc.stderr)
        else:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(error, proc.stderr)
            self.assertEqual(list(self.root.glob(".maven-release-*")), [])

    def create_subkey(self):
        env = {"GNUPGHOME": str(self.home), "PATH": os.environ["PATH"]}

        def gpg(*args):
            return subprocess.run(
                ["gpg", "--no-options", "--batch", "--no-tty", "--disable-dirmngr",
                 "--pinentry-mode", "loopback", "--passphrase-fd", "0", *args],
                input=self.env["MAVEN_GPG_PASSPHRASE"] + "\n", env=env,
                check=True, capture_output=True, text=True, timeout=45,
            ).stdout

        gpg("--quick-generate-key", "Disposable Pyloros Test", "ed25519", "cert", "1d")
        keys = gpg("--with-colons", "--list-secret-keys")
        self.fingerprint = next(line.split(":")[9] for line in keys.splitlines() if line.startswith("fpr:"))
        gpg("--quick-add-key", self.fingerprint, "ed25519", "sign", "1d")
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, check=True)

    def test_exact_bytes_and_central_bundle(self):
        self.create_subkey()
        original = {p.name: p.read_bytes() for p in self.signed.iterdir()}
        original[self.base + ".pom"] = self.pom.read_bytes()
        self.assertEqual(len(original), 9)
        self.run_package()
        scripts = self.root / "scripts"
        scripts.mkdir()
        verify = scripts / "verify_release_artifacts.sh"
        for name in (verify.name, "natives_jars.py"):
            (scripts / name).write_bytes((SCRIPTS / name).read_bytes())
        natives_jars.verify(self.target, self.base, self.root, self.core)
        subprocess.run(["bash", str(verify), "--natives", "--verify-signatures"],
                       env={"PATH": os.environ["PATH"], "GNUPGHOME": str(self.home)},
                       cwd=self.root, check=True, capture_output=True, timeout=30)
        bundle = self.target / "central-publishing" / "central-bundle.zip"
        release = self.root / "release"
        checksums, digest = central.stage_bundle(self.target, bundle, self.version, release)
        manifest = central.verify_staged_release(
            release, checksums, self.version, bundle_zip=bundle, bundle_sha256=digest)
        self.assertEqual(sorted(manifest), self.expected)
        with zipfile.ZipFile(bundle) as archive:
            prefix = f"ie/klatt/pyloros/pyloros/{self.version}/"
            for name, data in original.items():
                self.assertEqual((release / name).read_bytes(), data)
                self.assertEqual(archive.read(prefix + name), data)
                for algo in ("md5", "sha1", "sha256", "sha512"):
                    recorded = archive.read(prefix + name + "." + algo).decode()
                    self.assertEqual(recorded, hashlib.new(algo, data, usedforsecurity=False).hexdigest())
        self.run_package("already exist")
        self.assertEqual(central.sha256_file(bundle), digest)

    def test_reject_incomplete_or_extra_inputs(self):
        extra = self.signed / "unexpected.txt"
        extra.write_text("extra")
        self.run_package("exactly")
        extra.unlink()
        self.jar.unlink()
        self.run_package("exactly")
        self.jar.symlink_to(self.pom)
        self.run_package("regular file")
        self.jar.unlink()
        self.make_jar(self.jar, signed=False)
        self.run_package("signature metadata")
        self.assertFalse(self.target.exists())

    def test_reject_wrong_pom_and_credentials(self):
        self.fingerprint = "ABCDEF"
        self.run_package("fingerprint")
        self.fingerprint = "A" * 40
        self.home.chmod(0o755)
        self.run_package("private absolute")
        self.home.chmod(0o700)
        self.run_package("returned non-zero")
        self.pom.write_bytes(self.pom.read_bytes().replace(b"ie.klatt.pyloros", b"wrong", 1))
        self.run_package("POM groupId")
        self.assertFalse(self.target.exists())

    def test_require_exact_issuer(self):
        other = b"B" * 40
        primary = self.fingerprint.encode()
        valid = b"[GNUPG:] VALIDSIG " + other + b" 2026-01-01 1 0 4 0 22 8 00 " + primary + b"\n"
        package.check_issuer(valid, self.fingerprint)
        package.check_issuer(valid.replace(other, primary), self.fingerprint)
        for status in (b"", valid + valid, valid.replace(primary, other), valid + b"[GNUPG:] REVKEYSIG X"):
            with self.assertRaises(ValueError):
                package.check_issuer(status, self.fingerprint)


if __name__ == "__main__":
    unittest.main()
