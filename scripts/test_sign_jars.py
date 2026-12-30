"""Offline JAR signing checks. Real JDK rehearsal plus a simulated Certum provider."""

import hashlib
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sign_jars as sj

VERSION = "1.4.0"
LEAF = b"synthetic leaf"
PEM = ssl.DER_cert_to_PEM_cert(LEAF)
THUMBPRINT = hashlib.sha1(LEAF).hexdigest()
REPORT = """Digest algorithm: SHA-256
Signature algorithm: SHA256withRSA, 2048-bit key
jar verified.
"""


def sample(path, payload=b"synthetic payload", extra=()):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(sj.MANIFEST, b"Manifest-Version: 1.0\r\n\r\n")
        archive.writestr("payload/", b"")
        archive.writestr("payload/test", payload)
        for name in extra:
            archive.writestr(name, b"synthetic")


class SigningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src, self.dst, self.cert = self.root / "unsigned", self.root / "signed", self.root / "test.cer"
        self.src.mkdir()
        self.inputs = [self.src / n for n in sj.expected_release_files(VERSION) if n.endswith(".jar")]
        for path in self.inputs:
            sample(path)
        self.common = ["--version", VERSION, "--unsigned", str(self.src), "--signed", str(self.dst)]
        self.offline = [*self.common, "--test-certificate", str(self.cert)]
        self.lib, self.der = self.root / "libssign_pkcs11.so", self.root / "intermediate.der"
        self.lib.write_bytes(b"synthetic provider")
        self.der.write_bytes(b"synthetic intermediate")
        self.live = [*self.common, "--thumbprint", THUMBPRINT.upper(), "--pkcs11-lib", str(self.lib),
                     "--pkcs11-sha256", sj.sha256_file(self.lib), "--cert-chain", str(self.der),
                     "--cert-chain-sha256", sj.sha256_file(self.der)]

    def test_jdk_disposable_rehearsal_and_independent_verification(self):
        before = [p.read_bytes() for p in self.inputs]
        self.assertEqual(0, sj.main(["sign", *self.offline]))
        self.assertEqual(before, [p.read_bytes() for p in self.inputs])
        self.assertEqual({p.name for p in self.inputs}, {p.name for p in self.dst.iterdir()})
        self.assertTrue(self.cert.is_file())
        self.assertFalse(list(self.root.rglob("*.p12")))
        self.assertEqual(0, sj.main(["verify", *self.offline]))
        sample(self.inputs[0], b"changed")
        with self.assertRaisesRegex(SystemExit, "contents differ"):
            sj.main(["verify", *self.offline])

    def test_jdk_verifies_only_the_embedded_chain_against_the_supplied_root(self):
        def run(*cmd, check=True):
            return subprocess.run(cmd, cwd=self.root, check=check, capture_output=True,
                                  text=True, timeout=sj.TIMEOUT)

        extensions = self.root / "certificate.cnf"
        extensions.write_text(
            "[req]\n"
            "distinguished_name = subject\n"
            "[subject]\n"
            "CN = Pyloros test certificate\n"
            "[ca]\n"
            "basicConstraints = critical,CA:true\n"
            "keyUsage = critical,keyCertSign,cRLSign\n"
            "[signer]\n"
            "basicConstraints = critical,CA:false\n"
            "keyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = codeSigning\n",
            encoding="ascii",
        )
        run("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "1", "-subj", "/CN=Pyloros test root", "-keyout", "root.key",
            "-out", "root.pem", "-config", str(extensions), "-extensions", "ca")
        for serial, (name, issuer, role) in enumerate((
            ("ca2", "root", "ca"),
            ("ca1", "ca2", "ca"),
            ("leaf", "ca1", "signer"),
        ), start=2):
            run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-config", str(extensions), "-subj", f"/CN=Pyloros test {name}", "-keyout", f"{name}.key",
                "-out", f"{name}.csr")
            run("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.pem",
                "-CAkey", f"{issuer}.key", "-set_serial", str(serial), "-days", "1",
                "-sha256", "-extfile", str(extensions), "-extensions", role,
                "-out", f"{name}.pem")

        run("openssl", "pkcs12", "-export", "-inkey", "leaf.key", "-in", "leaf.pem",
            "-name", "test", "-out", "signer.p12", "-passout", "pass:disposable")
        chain = self.root / "chain.pem"
        leaf_and_ca1 = (self.root / "leaf.pem").read_bytes() + (self.root / "ca1.pem").read_bytes()
        chain.write_bytes(leaf_and_ca1)
        verify_chain = ("java", str(sj.SCRIPT_DIR / "VerifyJarSignerChain.java"), "root.pem")
        sign = ("jarsigner", "-keystore", "signer.p12", "-storepass", "disposable",
                "-certchain", str(chain), "-sigalg", "SHA256withRSA", "-digestalg", "SHA-256")
        run(*sign, "-signedjar", "incomplete.jar", str(self.inputs[0]), "test")
        rejected = run(*verify_chain, "incomplete.jar", check=False)
        self.assertNotEqual(0, rejected.returncode)
        self.assertIn("CertPathValidatorException", rejected.stderr)

        chain.write_bytes(leaf_and_ca1 + (self.root / "ca2.pem").read_bytes())
        run(*sign, "-signedjar", "complete.jar", str(self.inputs[0]), "test")
        run(*verify_chain, "complete.jar")

    def test_validate_all_inputs_before_provider_access(self):
        last = self.inputs[-1]
        with patch.object(sj.jdk, "_run_tool") as command:
            for entry in ("META-INF/OLD.RSA", "meta-inf/old.sf", "META-INF/SIG-FOO", "../file", "a\\b"):
                with self.subTest(entry=entry), self.assertRaises(SystemExit):
                    sample(last, extra=[entry])
                    sj.main(["sign", *self.live])
            last.unlink()
            with self.assertRaisesRegex(SystemExit, "exactly"):
                sj.main(["sign", *self.live])
            last.symlink_to(self.inputs[0])
            with self.assertRaisesRegex(SystemExit, "regular file"):
                sj.main(["sign", *self.live])
            last.unlink()
            sample(last)
            sample(self.src / "extra.jar")
            with self.assertRaisesRegex(SystemExit, "exactly"):
                sj.main(["sign", *self.live])
            command.assert_not_called()
        self.assertFalse(self.dst.exists())

    def test_pins_arguments_and_no_partial_output(self):
        with patch.object(sj.jdk, "_run_tool") as command:
            for path in (self.lib, self.der):
                old = path.read_bytes()
                path.write_bytes(b"changed")
                with self.assertRaisesRegex(SystemExit, "SHA-256 mismatch"):
                    sj.main(["sign", *self.live])
                path.write_bytes(old)
            for certificate in ("CERTUM_CROSS_CA", "CERTUM_OLD_ROOT"):
                with patch.object(sj, certificate, self.der), \
                        self.assertRaisesRegex(SystemExit, "SHA-256 mismatch"):
                    sj.main(["sign", *self.live])
            with self.assertRaisesRegex(SystemExit, "thumbprint"):
                sj.main(["verify", *self.common, "--thumbprint", "012"])
            with self.assertRaisesRegex(SystemExit, "live provider"):
                sj.main(["sign", *self.offline, "--pkcs11-lib", str(self.lib)])
            command.assert_not_called()
            command.return_value = ssl.DER_cert_to_PEM_cert(b"wrong leaf")
            with patch.dict(os.environ, CERTUM_EMAIL="synthetic", CERTUM_OTP="dummy"), \
                    self.assertRaisesRegex(SystemExit, "thumbprint"):
                sj.main(["sign", *self.live])
            self.assertEqual(command.call_count, 1)
        self.assertFalse(self.dst.exists())

    def test_live_session_isolated_from_verification(self):
        sessions = []
        calls = []
        signed = []

        def provider(name, cmd, *, env, timeout, disposable_signer=False):
            calls.append(name)
            self.assertFalse(disposable_signer)
            self.assertNotIn("UNRELATED_SECRET", env)
            self.assertNotIn("CERTUM_TOKEN", env)
            if name in ("keytool", "jarsigner") and "-printcert" not in cmd:
                self.assertEqual(env["CERTUM_OTP"], "synthetic seed")
                self.assertEqual(env["CERTUM_EMAIL"], "synthetic account")
                self.assertNotIn("synthetic", " ".join(cmd))
                sessions.append(env["XDG_RUNTIME_DIR"])
                self.assertTrue((Path(sessions[-1]) / "ssign").is_dir())
                if name == "keytool":
                    return PEM
                self.assertEqual(cmd[-1], sj.jdk.DEFAULT_ALIAS)
                for flag, value in (("-tsa", sj.jdk.DEFAULT_TSA_URL), ("-sigfile", "PYLOROS"),
                                    ("-sigalg", "SHA256withRSA"), ("-digestalg", "SHA-256")):
                    self.assertEqual(cmd[cmd.index(flag) + 1], value)
                chain = Path(cmd[cmd.index("-certchain") + 1]).read_text(encoding="ascii")
                self.assertEqual(
                    [PEM.strip(), ssl.DER_cert_to_PEM_cert(self.der.read_bytes()).strip(),
                     ssl.DER_cert_to_PEM_cert(sj.CERTUM_CROSS_CA.read_bytes()).strip()],
                    sj.jdk.PEM_CERT_RE.findall(chain),
                )
                signed.append(cmd[-2])
                with zipfile.ZipFile(cmd[-2], "a") as archive:
                    for item in archive.infolist():
                        self.assertEqual(item.create_system, 0)
                    for entry in sj.SIGNATURES:
                        archive.writestr(entry, b"synthetic")
                return "jar signed.\n"
            self.assertFalse({"CERTUM_OTP", "CERTUM_EMAIL", "XDG_RUNTIME_DIR"} & env.keys())
            if name == "JAR signer chain with the older Certum root":
                self.assertEqual(["java", str(sj.SCRIPT_DIR / "VerifyJarSignerChain.java"),
                                  str(sj.CERTUM_OLD_ROOT), *signed], cmd)
                return ""
            if name == "keytool":
                return f"Signer #1:\nCertificate #1:\n{PEM}\nTimestamp:\n{PEM}"
            self.assertIn("-strict", cmd)
            self.assertNotIn("-keystore", cmd)
            return REPORT

        with patch.dict(os.environ, CERTUM_EMAIL="synthetic account", CERTUM_OTP="synthetic seed",
                        CERTUM_TOKEN="unused", UNRELATED_SECRET="suppressed"), \
                patch.object(sj.jdk, "_run_tool", side_effect=provider), patch("builtins.print"):
            self.assertEqual(0, sj.main(["sign", *self.live]))
        self.assertEqual(9, len(sessions))
        self.assertEqual(1, len(set(sessions)))
        self.assertFalse(Path(sessions[0]).exists())
        self.assertEqual(8, calls.count("jarsigner -verify"))
        self.assertEqual(1, calls.count("JAR signer chain with the older Certum root"))

    def test_strict_verification_rejects_missing_timestamp_second_signer_or_wrong_pin(self):
        source = self.inputs[0]
        self.dst.mkdir()
        target = self.dst / source.name
        sample(target, extra=sj.SIGNATURES)
        for report, reason in ((f"Signer #1:\n{PEM}", "timestamp"),
                               (f"Signer #1:\n{PEM}Signer #2:\n{PEM}", "single JAR signer"),
                               ("Signer #1:\nTimestamp:\n" + ssl.DER_cert_to_PEM_cert(b"other"), "thumbprint")):
            with patch.object(sj.jdk, "_run_tool", side_effect=[REPORT, report]), \
                    self.assertRaisesRegex(ValueError, reason):
                sj.verify([(source, target)], self.root, {}, None, THUMBPRINT)
        for extra in (sj.SIGNATURES | {"other"}, sj.SIGNATURES | {"META-INF/OTHER.EC"}, set()):
            sample(target, extra=extra)
            with self.assertRaises(ValueError):
                sj.compare(source, target)

    def test_self_signed_warning_allowed_only_for_disposable_signing(self):
        output = "jar signed.\n\nWarning: \nThe signer's certificate is self-signed.\n"
        result = subprocess.CompletedProcess([], 0, stdout=output, stderr="")
        with patch.object(subprocess, "run", return_value=result):
            run = sj.jdk._run_tool
            self.assertEqual(output, run("jarsigner", ["jarsigner"], env={}, timeout=1, disposable_signer=True))
            with self.assertRaisesRegex(ValueError, "warnings"):
                run("jarsigner", ["jarsigner"], env={}, timeout=1)
            result.stdout += "Another warning\n"
            with self.assertRaisesRegex(ValueError, "warnings"):
                run("jarsigner", ["jarsigner"], env={}, timeout=1, disposable_signer=True)


if __name__ == "__main__":
    unittest.main()
