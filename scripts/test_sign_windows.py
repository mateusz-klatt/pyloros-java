import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import sign_windows

CREDENTIALS = {"CERTUM_EMAIL": "signer.invalid", "CERTUM_OTP": "seed"}


@unittest.skipIf(os.name == "nt", "the signer stub is a POSIX shell script")
class SignWindowsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.files = self.root / "files"
        self.files.mkdir()
        (self.files / "a.exe").write_bytes(b"MZa")
        (self.files / "b.dll").write_bytes(b"MZb")
        self.manifest = sign_windows.manifest(self.files)
        self.write_signer('for f in "$@"; do printf signed >> "$f"; done')

    def write_signer(self, body):
        self.signer = self.root / "ssign"
        self.signer.write_text(f"#!/bin/sh\n{body}\n")

    def run_main(self, environment=CREDENTIALS, **overrides):
        arguments = {
            "--signer": str(self.signer),
            "--signer-sha256": sign_windows.sha256_file(self.signer),
            "--directory": str(self.files),
            "--manifest": self.manifest,
            **overrides,
        }
        output = io.StringIO()
        with mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(output):
            for name in CREDENTIALS.keys() - environment.keys():
                os.environ.pop(name, None)
            sign_windows.main([item for pair in arguments.items() for item in pair])
        return output.getvalue()

    def assert_fails(self, message, **options):
        with self.assertRaises(SystemExit) as raised:
            self.run_main(**options)
        self.assertIn(message, str(raised.exception.code))

    def test_signs_all_files_in_one_call(self):
        calls = self.root / "calls"
        self.write_signer(f'echo call >> "{calls}"; for f in "$@"; do printf signed >> "$f"; done')
        output = self.run_main()
        self.assertEqual(output, sign_windows.manifest(self.files))
        self.assertNotEqual(output, self.manifest)
        self.assertEqual(calls.read_text(), "call\n")

    def test_refuses_missing_credentials(self):
        self.assert_fails("no Certum credentials", environment={})
        self.assertEqual(sign_windows.manifest(self.files), self.manifest)

    def test_refuses_changed_input_extra_file_and_signer(self):
        self.assert_fails("signer does not match", **{"--signer-sha256": "0" * 64})
        (self.files / "a.exe").write_bytes(b"MZx")
        self.assert_fails("SHA-256 mismatch: a.exe")
        (self.files / "c.dll").write_bytes(b"MZc")
        self.assert_fails("Unexpected files to sign")

    def test_refuses_failed_or_partial_signing(self):
        self.write_signer("exit 1")
        self.assert_fails("Windows signing failed")
        self.write_signer('printf signed >> "$1"')
        self.assert_fails("left a file unsigned")

    def test_refuses_invalid_manifest(self):
        for text in ("", "abc  a.exe", f"{'0' * 64}  ../a.exe", f"{'0' * 64} a.exe"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                sign_windows.parse_manifest(text)


if __name__ == "__main__":
    unittest.main()
