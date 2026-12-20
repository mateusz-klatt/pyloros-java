"""Offline unit tests for scripts/verify_jarsigner_pkcs11.py (never contacts Certum)."""

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).parent))
import verify_jarsigner_pkcs11 as vjp


def _write_fake_jarsigner(directory: Path, mode: str = "ok") -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    log_path = directory / "invocations.jsonl"
    script = directory / "fake_jarsigner.py"
    script.write_text(
        f"""#!{sys.executable}
import json
import os
from pathlib import Path
import sys

log_path = Path({str(log_path)!r})
args = sys.argv[1:]
cfg_content = None
if "-providerArg" in args:
    cfg_content = Path(args[args.index("-providerArg") + 1]).read_text(encoding="utf-8")
chain_content = None
if "-certchain" in args:
    chain_content = Path(args[args.index("-certchain") + 1]).read_text(encoding="ascii")

record = {{
    "args": args,
    "cfg": cfg_content,
    "chain": chain_content,
    "has_email": bool(os.environ.get("CERTUM_EMAIL")),
    "has_token": bool(os.environ.get("CERTUM_TOKEN")),
    "has_seed": "CERTUM_OTP" in os.environ,
    "pin": os.environ.get("PYLOROS_PKCS11_PIN"),
    "xdg_dir_exists": Path(os.environ.get("XDG_RUNTIME_DIR", ""), "ssign").is_dir(),
}}
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\\n")

mode = {mode!r}
if mode == "fail_echo_secret":
    sys.stderr.write(
        f"signing failed for {{os.environ.get('CERTUM_EMAIL')}} token={{os.environ.get('CERTUM_TOKEN')}}\\n"
    )
    sys.exit(1)
if "-verify" in args:
    if mode == "warn":
        print("jar verified.\\nWarning:\\nThe signer's certificate chain is invalid.")
    elif mode == "bad_verify":
        print("not jar verified.")
    else:
        print("jar verified.")
elif mode == "warn_sign":
    print("jar signed.")
    print("Warning: provider warning", file=sys.stderr)
elif mode == "bad_sign":
    print("not jar signed.")
else:
    print("jar signed.")
""",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script, log_path


def _write_fake_keytool(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "fake_keytool.py"
    script.write_text(
        f"""#!{sys.executable}
print("-----BEGIN CERTIFICATE-----\\nTEVBRi1DRVJUCg==\\n-----END CERTIFICATE-----")
""",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


class VerifyJarsignerPkcs11Test(unittest.TestCase):
    def test_signs_and_verifies_two_probe_jars_and_converts_der_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_lib = root / "libssign_pkcs11.so"
            fake_lib.write_bytes(b"placeholder-pkcs11")
            fake_der = root / "ccsca2021.der"
            fake_der.write_bytes(b"\x30\x82\x01\x00fake-der-cert")
            fake_js, log_path = _write_fake_jarsigner(root, mode="ok")
            fake_kt = _write_fake_keytool(root)

            verified = vjp.verify_jarsigner_pkcs11(
                pkcs11_lib=fake_lib,
                cert_chain=fake_der,
                jarsigner_bin=str(fake_js),
                keytool_bin=str(fake_kt),
                env={
                    "PATH": os.environ.get("PATH", ""),
                    "CERTUM_EMAIL": "operator@example.invalid",
                    "CERTUM_TOKEN": "123456",
                    "CERTUM_OTP": "must-not-be-forwarded",
                },
            )
            self.assertEqual(verified, ["probe-1.jar", "probe-2.jar"])

            records = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            # 2 JARs x (sign + verify) = 4 invocations
            self.assertEqual(len(records), 4)
            sign_calls = [r for r in records if "-verify" not in r["args"]]
            verify_calls = [r for r in records if "-verify" in r["args"]]
            self.assertEqual(len(sign_calls), 2)
            self.assertEqual(len(verify_calls), 2)
            for call in records:
                self.assertIn("-J-Duser.language=en", call["args"])
                self.assertIn("-J-Duser.country=US", call["args"])
                self.assertFalse(call["has_seed"])
                self.assertFalse(Path(call["args"][-1 if "-verify" in call["args"] else -2]).exists())
            for call in sign_calls:
                self.assertIn("-addprovider", call["args"])
                self.assertIn("SunPKCS11", call["args"])
                self.assertIn("-storepass:env", call["args"])
                self.assertIn("PYLOROS_PKCS11_PIN", call["args"])
                self.assertIn("-tsa", call["args"])
                self.assertIn(vjp.DEFAULT_TSA_URL, call["args"])
                self.assertIn(vjp.DEFAULT_ALIAS, call["args"])
                self.assertNotIn("123456", call["args"])
                self.assertNotIn("operator@example.invalid", call["args"])
                self.assertTrue(call["has_email"])
                self.assertTrue(call["has_token"])
                self.assertTrue(call["xdg_dir_exists"])
                self.assertIn(str(fake_lib.resolve()), call["cfg"])
                self.assertEqual(call["chain"].count("-----BEGIN CERTIFICATE-----"), 2)
                self.assertTrue(call["chain"].startswith("-----BEGIN CERTIFICATE-----\nTEVBRi1DRVJUCg=="))
            for call in verify_calls:
                self.assertIn("-strict", call["args"])
                self.assertFalse(call["has_email"])
                self.assertFalse(call["has_token"])
                self.assertIsNone(call["pin"])

    def test_redacts_secrets_on_failure_and_rejects_warnings_and_bad_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_lib = root / "libssign_pkcs11.so"
            fake_lib.write_bytes(b"placeholder-pkcs11")
            env = {
                "PATH": os.environ.get("PATH", ""),
                "CERTUM_EMAIL": "secret-email@example.invalid",
                "CERTUM_TOKEN": "654321",
            }

            fail_js, _ = _write_fake_jarsigner(root / "fail", mode="fail_echo_secret")
            with self.assertRaises(ValueError) as ctx:
                vjp.verify_jarsigner_pkcs11(
                    pkcs11_lib=fake_lib,
                    jarsigner_bin=str(fail_js),
                    env=env,
                )
            msg = str(ctx.exception)
            self.assertNotIn("secret-email@example.invalid", msg)
            self.assertNotIn("654321", msg)
            self.assertNotIn("signing failed for", msg)
            self.assertIn("exited with code 1", msg)

            warn_dir = root / "warn"
            warn_dir.mkdir()
            warn_js, _ = _write_fake_jarsigner(warn_dir, mode="warn")
            with self.assertRaisesRegex(ValueError, "emitted warnings"):
                vjp.verify_jarsigner_pkcs11(
                    pkcs11_lib=fake_lib,
                    jarsigner_bin=str(warn_js),
                    env=env,
                )

            with self.assertRaisesRegex(ValueError, "Invalid TSA URL"):
                vjp.verify_jarsigner_pkcs11(
                    pkcs11_lib=fake_lib,
                    tsa_url="file:///etc/passwd",
                    jarsigner_bin=str(warn_js),
                    env=env,
                )

            with self.assertRaisesRegex(ValueError, "CERTUM_EMAIL"):
                vjp.verify_jarsigner_pkcs11(
                    pkcs11_lib=fake_lib,
                    jarsigner_bin=str(warn_js),
                    env={"PATH": os.environ.get("PATH", "")},
                )

    def test_probe_has_no_posix_attributes_that_trigger_jdk_warnings(self):
        with tempfile.TemporaryDirectory() as tmp:
            jar = Path(tmp) / "probe.jar"
            vjp._create_probe_jar(jar, "sample")
            with zipfile.ZipFile(jar) as archive:
                self.assertEqual(archive.namelist(), ["META-INF/MANIFEST.MF", "probe/sample.txt"])
                for entry in archive.infolist():
                    self.assertEqual(entry.create_system, 0)
                    self.assertEqual(entry.external_attr, 0x20)
                    self.assertTrue(archive.read(entry))

    def test_only_a_six_digit_code_is_accepted(self):
        for token in ("", "12345", "1234567", "١٢٣٤٥٦", "123456\n", "abcdef"):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "CERTUM_TOKEN"):
                vjp._build_child_env(
                    {"CERTUM_EMAIL": "a@example.invalid", "CERTUM_TOKEN": token, "CERTUM_OTP": "ignored"},
                    Path("."),
                )

    def test_invalid_inputs_are_rejected_before_keytool_or_signing(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(vjp, "_run_tool") as run:
            root = Path(tmp)
            placeholder = root / "placeholder"
            placeholder.write_bytes(b"fixture")
            jar = root / "valid.jar"
            vjp._create_probe_jar(jar, "valid")
            symlink = root / "link.jar"
            symlink.symlink_to(jar)
            invalid = [
                {"jars": [jar, root / "missing.jar"]},
                {"jars": [jar, jar]},
                {"jars": [symlink]},
                {"jars": [placeholder]},
                {"alias": "-option"},
                {"alias": "test\nname"},
                {"tsa_url": "https://:443"},
                {"tsa_url": "https://example.invalid:bad"},
                {"tsa_url": "https://example.invalid:65536"},
                {"tsa_url": "https://user@example.invalid"},
                {"tsa_url": "https://example.invalid/?token=test"},
                {"tsa_url": "http://example.invalid/a b"},
            ]
            for args in invalid:
                with self.subTest(args=args), self.assertRaises(ValueError):
                    vjp.verify_jarsigner_pkcs11(
                        pkcs11_lib=placeholder,
                        cert_chain=placeholder,
                        jarsigner_bin=sys.executable,
                        keytool_bin=sys.executable,
                        env={"CERTUM_EMAIL": "a@example.invalid", "CERTUM_TOKEN": "123456"},
                        **args,
                    )
            run.assert_not_called()

    def test_refuses_partial_success_messages_and_signing_warnings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            library = root / "placeholder"
            library.write_bytes(b"fixture")
            jar = root / "original.jar"
            vjp._create_probe_jar(jar, "test")
            initial = jar.read_bytes()
            for mode in ("bad_sign", "bad_verify", "warn_sign"):
                tool, _ = _write_fake_jarsigner(root / mode, mode)
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    vjp.verify_jarsigner_pkcs11(
                        pkcs11_lib=library,
                        jarsigner_bin=str(tool),
                        jars=[jar],
                        env={"CERTUM_EMAIL": "a@example.invalid", "CERTUM_TOKEN": "123456"},
                    )
                self.assertEqual(jar.read_bytes(), initial)


if __name__ == "__main__":
    unittest.main()
