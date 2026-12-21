"""Offline checks for secret selection and cleanup in the approval wrapper."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("approve_maven_release.sh")
PIV = "PYLOROS_PIV_PUBLIC_KEY_PEM"
LEGACY = "PYLOROS_MASTERCARD_PUBLIC_KEY_PEM"
MASTERCARD = "PYLOROS_MASTERCARD_PUBLIC_KEYS_PEM"
VISA = "PYLOROS_VISA_PUBLIC_KEYS_PEM"

# Check the narrow boundary between the wrapper and the JVM. PEM parsing and
# decisions are exercised against the SDK separately in ReleaseApprovalSmoke.
JAVA = r"""#!/usr/bin/env python3
import os
import pathlib
import sys
files = sys.argv[sys.argv.index("ie.klatt.pyloros.example.ReleaseApproval") + 5:]
expected = {
    "piv-p256": ["SYNTHETIC-piv"],
    "mastercard-cda": ["SYNTHETIC-legacy"],
    "emv": ["SYNTHETIC-mc1\r\nmc2", "SYNTHETIC-visa1\nvisa2"],
}[os.environ["TOKEN_PROFILE"]]
assert all("SYNTHETIC-" not in item for item in [*sys.argv, *os.environ.values()])
assert len(files) == len(expected)
for name, data in zip(files, expected):
    path = pathlib.Path(name)
    assert path.stat().st_mode & 0o077 == 0
    assert path.read_bytes() == data.encode()
print("JVM invoked")
sys.exit(int(os.environ["SIMULATE_STATUS"]))
"""


@unittest.skipIf(os.name == "nt", "The gate runs on Linux")
class GateTests(unittest.TestCase):
    def invoke(self, mode, omit=None, status=0):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            java = folder / "java"
            java.write_text(JAVA)
            java.chmod(0o700)
            env = {
                "PATH": work + os.pathsep + os.environ["PATH"],
                "RUNNER_TEMP": work, "GATE_DIR": work, "LIB_SHA": "lib", "JNI_SHA": "jni",
                "TOKEN_PROFILE": mode, "SIMULATE_STATUS": str(status),
                "PYLOROS_SERVER_DNS": "example.invalid",
                "PYLOROS_CA_CERT_PEM": "SYNTHETIC-ca",
                "PYLOROS_CLIENT_CERT_PEM": "SYNTHETIC-cert",
                "PYLOROS_CLIENT_KEY_PEM": "SYNTHETIC-client",
                PIV: "SYNTHETIC-piv", LEGACY: "SYNTHETIC-legacy",
                MASTERCARD: "SYNTHETIC-mc1\r\nmc2", VISA: "SYNTHETIC-visa1\nvisa2",
            }
            env.pop(omit, None)
            proc = subprocess.run(["bash", str(SCRIPT)], env=env, text=True, capture_output=True, timeout=15)
            self.assertNotIn("SYNTHETIC-", proc.stdout + proc.stderr)
            self.assertEqual(list(folder.iterdir()), [java])
            return proc

    def test_select_only_the_requested_keys(self):
        for mode in ("piv-p256", "mastercard-cda", "emv"):
            with self.subTest(mode=mode):
                result = self.invoke(mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("JVM invoked", result.stdout)

    def test_missing_secret_or_unknown_mode_fails_without_fallback(self):
        for mode, missing in (("piv-p256", PIV), ("mastercard-cda", LEGACY),
                              ("emv", MASTERCARD), ("emv", VISA), ("other", None)):
            with self.subTest(mode=mode, missing=missing):
                result = self.invoke(mode, missing)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("JVM invoked", result.stdout)

    def test_denial_is_propagated_and_files_are_removed(self):
        result = self.invoke("emv", status=1)
        self.assertIn("JVM invoked", result.stdout)
        self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main()
