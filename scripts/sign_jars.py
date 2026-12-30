#!/usr/bin/env python3
"""Embed Certum signatures before GPG, or verify the exact eight signed JARs.

Live sign reads CERTUM_EMAIL and CERTUM_OTP only for the pinned PKCS#11
provider. The separate verify step needs no provider or account credentials.
For offline rehearsals only, --test-certificate creates (or verifies with)
a public certificate. Its temporary private key is never exported.
"""

import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
import tempfile
import zipfile

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import verify_jarsigner_pkcs11 as jdk
from upload_central_bundle import expected_release_files, require_regular_file, sha256_file

MANIFEST = "META-INF/MANIFEST.MF"
SIGNATURES = {"META-INF/PYLOROS.SF", "META-INF/PYLOROS.RSA"}
SIGNATURE_RE = re.compile(r"META-INF/(?:[^/]*\.(?:SF|RSA|DSA|EC)|SIG-[^/]*)", re.I)
PASSWORD = "PYLOROS_DISPOSABLE_STOREPASS"
TIMEOUT = jdk.DEFAULT_TIMEOUT_SECONDS
CERTUM_CROSS_CA = SCRIPT_DIR / "certificates/ctnca-ctnca2.der"
CERTUM_CROSS_CA_SHA256 = "08e7eac998a62c4155cc4cbc5eda32f5b41a12c012f29ab3433bd366348149f0"
CERTUM_OLD_ROOT = SCRIPT_DIR / "certificates/ctnca.der"
CERTUM_OLD_ROOT_SHA256 = "5c58468d55f58e497e743982d2b50010b6d165374acf83a7d4a32db768c4408e"


def jars(directory: Path, version: str) -> list[Path]:
    names = [name for name in expected_release_files(version) if name.endswith(".jar")]
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Expected a JAR directory")
    actual = {p.name for p in directory.iterdir() if p.suffix.lower() == ".jar"}
    if actual != set(names) or len(names) != 8:
        raise ValueError("Expected exactly the eight release JARs")
    paths = [directory / name for name in names]
    for path in paths:
        require_regular_file(path, "JAR")
    return paths


def entries(archive: zipfile.ZipFile, *, signed: bool) -> set[str]:
    names = set()
    for item in archive.infolist():
        name = item.filename
        if (item.orig_filename != name or "\\" in name or not name.isprintable()
                or any(part in ("", ".", "..") for part in name.removesuffix("/").split("/"))
                or (item.is_dir() and item.file_size) or name in names
                or (name.upper() == MANIFEST and name != MANIFEST)):
            raise ValueError("Unsafe or duplicate JAR entry")
        names.add(name)
    signatures = {n for n in names if SIGNATURE_RE.fullmatch(n)}
    if signatures != (SIGNATURES if signed else set()):
        raise ValueError("Unexpected JAR signatures")
    if MANIFEST not in names or not any(not n.endswith("/") for n in names - signatures - {MANIFEST}):
        raise ValueError("Missing manifest or JAR payload")
    return names - signatures


def normalize(source: Path, target: Path) -> None:
    # Maven records POSIX modes, which jarsigner warns are outside the signature.
    # Preserve names, timestamps, compression method and contents, drop host metadata.
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(target, "x") as dst:
        entries(src, signed=False)
        for item in src.infolist():
            info = zipfile.ZipInfo(item.filename, item.date_time)
            info.create_system = 0  # MS-DOS
            info.external_attr = 0x10 if item.is_dir() else 0x20
            dst.writestr(info, src.read(item), compress_type=item.compress_type)


def compare(original: Path, signed: Path) -> None:
    with zipfile.ZipFile(original) as src, zipfile.ZipFile(signed) as dst:
        if entries(src, signed=False) != entries(dst, signed=True):
            raise ValueError(f"{signed.name}: JAR entries differ")
        for name in src.namelist():
            before, after = src.read(name), dst.read(name)
            if name == MANIFEST:
                # The JDK adds per-entry digest sections after the main attributes.
                before = before.partition(b"\r\n\r\n")[0]
                after = after.partition(b"\r\n\r\n")[0]
            if before != after:
                raise ValueError(f"{signed.name}: JAR contents differ")


def check_leaf(pem: str, expected: str) -> None:
    leaf = jdk.PEM_CERT_RE.search(pem)
    if not leaf:
        raise ValueError("Missing leaf certificate")
    der = ssl.PEM_cert_to_DER_cert(leaf.group())
    # Existing Windows certificate identifier. JAR signatures use SHA-256.
    if hashlib.sha1(der).hexdigest() != expected:
        raise ValueError("Unexpected signer thumbprint")


def check_digest(path: Path, digest: str) -> None:
    require_regular_file(path, "Signing input")
    if sha256_file(path) != digest:
        raise ValueError("Signing input SHA-256 mismatch")


def live_signer(args, work: Path, env: dict[str, str]) -> tuple[list[str], str]:
    if not all((args.pkcs11_lib, args.pkcs11_sha256, args.cert_chain, args.cert_chain_sha256)):
        raise ValueError("Live signing requires the provider, DER intermediate and both SHA-256 digests")
    check_digest(args.pkcs11_lib, args.pkcs11_sha256)
    check_digest(args.cert_chain, args.cert_chain_sha256)
    check_digest(CERTUM_CROSS_CA, CERTUM_CROSS_CA_SHA256)
    check_digest(CERTUM_OLD_ROOT, CERTUM_OLD_ROOT_SHA256)
    if b"-----BEGIN" in args.cert_chain.read_bytes():
        raise ValueError("Expected the pinned DER intermediate")
    cfg = work / "pkcs11.cfg"
    cfg.write_text(jdk._build_pkcs11_config(jdk._validate_pkcs11_library(args.pkcs11_lib)), encoding="utf-8")
    if not os.environ.get("CERTUM_EMAIL") or not os.environ.get("CERTUM_OTP"):
        raise ValueError("Live signing requires CERTUM_EMAIL and CERTUM_OTP")
    # ssign shares a session across keytool and all eight jarsigner processes.
    (work / "ssign").mkdir(mode=0o700)
    env.update(CERTUM_EMAIL=os.environ["CERTUM_EMAIL"], CERTUM_OTP=os.environ["CERTUM_OTP"],
               XDG_RUNTIME_DIR=str(work), PYLOROS_PKCS11_PIN="none")
    chain = jdk._prepare_cert_chain_pem(args.cert_chain, work, keytool_bin="keytool", cfg_path=cfg,
                                        alias=jdk.DEFAULT_ALIAS, child_env=env, timeout=TIMEOUT)
    chain_pem = chain.read_text(encoding="ascii")
    check_leaf(chain_pem, args.thumbprint)
    cross_signed_ca = ssl.DER_cert_to_PEM_cert(CERTUM_CROSS_CA.read_bytes())
    chain.write_text(chain_pem + cross_signed_ca, encoding="ascii")
    return ["-keystore", "NONE", "-storetype", "PKCS11", "-storepass:env", "PYLOROS_PKCS11_PIN",
            "-addprovider", "SunPKCS11", "-providerArg", str(cfg), "-certchain", str(chain),
            "-tsa", jdk.DEFAULT_TSA_URL, "-tsadigestalg", "SHA-256"], jdk.DEFAULT_ALIAS


def test_store(path: Path, env: dict[str, str]) -> list[str]:
    env[PASSWORD] = secrets.token_hex(24)
    return ["-keystore", str(path), "-storetype", "PKCS12", "-storepass:env", PASSWORD]


def disposable_signer(work: Path, env: dict[str, str], certificate: Path) -> tuple[list[str], str]:
    store = test_store(work / "signer.p12", env)
    alias = "rehearsal"
    jdk._run_tool("keytool", ["keytool", "-genkeypair", *store, "-alias", alias, "-keyalg", "RSA",
                              "-keysize", "2048", "-dname", "CN=Pyloros disposable rehearsal",
                              "-validity", "365", "-ext", "EKU=codeSigning", "-ext", "KU=digitalSignature"],
                  env=env, timeout=TIMEOUT)
    jdk._run_tool("keytool", ["keytool", "-exportcert", *store, "-alias", alias, "-file", str(certificate)],
                  env=env, timeout=TIMEOUT)
    return store, alias


def verify(pairs: list[tuple[Path, Path]], work: Path, env: dict[str, str],
           certificate: Path | None, thumbprint: str | None) -> None:
    trust = []
    if certificate is not None:
        require_regular_file(certificate, "Rehearsal certificate")
        trust = test_store(work / "trust.p12", env)
        jdk._run_tool("keytool", ["keytool", "-importcert", "-noprompt", *trust, "-file", str(certificate)],
                      env=env, timeout=TIMEOUT)
        thumbprint = hashlib.sha1(certificate.read_bytes()).hexdigest()
    for source, target in pairs:
        compare(source, target)
        report = jdk._run_tool("jarsigner -verify", ["jarsigner", "-verify", "-strict", "-verbose",
                                                     *trust, str(target)], env=env, timeout=TIMEOUT)
        lines = [line.strip() for line in report.splitlines()]
        if ("jar verified." not in lines or "Digest algorithm: SHA-256" not in lines
                or not any(line.startswith("Signature algorithm: SHA256withRSA,") for line in lines)):
            raise ValueError(f"{target.name}: missing verified SHA-256 RSA signature")
        certs = jdk._run_tool("keytool", ["keytool", "-printcert", "-jarfile", str(target), "-rfc"],
                              env=env, timeout=TIMEOUT)
        if re.findall(r"^Signer #[0-9]+:$", certs, re.M) != ["Signer #1:"]:
            raise ValueError(f"{target.name}: expected a single JAR signer")
        if certificate is None and "Timestamp:" not in certs.splitlines():
            raise ValueError(f"{target.name}: missing trusted timestamp")
        check_leaf(certs, thumbprint)
    if certificate is None:
        check_digest(CERTUM_OLD_ROOT, CERTUM_OLD_ROOT_SHA256)
        jdk._run_tool("JAR signer chain with the older Certum root",
                      ["java", str(SCRIPT_DIR / "VerifyJarSignerChain.java"), str(CERTUM_OLD_ROOT),
                       *(str(target) for _, target in pairs)], env=env, timeout=TIMEOUT)


def sign(args, work: Path, env: dict[str, str], sources: list[Path], staged: Path) -> Path | None:
    if args.signed.is_symlink() or (args.signed.exists() and
                                     (not args.signed.is_dir() or any(args.signed.iterdir()))):
        raise ValueError("Expected a new or empty output directory")
    # Validate all eight inputs before keytool can open a signing session.
    staged.mkdir(mode=0o700)
    for source in sources:
        normalize(source, staged / source.name)

    cert = args.test_certificate
    if cert is None:
        options, alias = live_signer(args, work, env)
    else:
        if any((args.pkcs11_lib, args.pkcs11_sha256, args.cert_chain, args.cert_chain_sha256)):
            raise ValueError("Rehearsal cannot use the live provider")
        if cert.is_symlink() or cert.exists() or cert.resolve().is_relative_to(args.signed.resolve()):
            raise ValueError("Expected a new public certificate path outside the signed JAR directory")
        cert = work / "rehearsal.cer"
        options, alias = disposable_signer(work, env, cert)

    for target in jars(staged, args.version):
        cmd = ["jarsigner", *options, "-sigfile", "PYLOROS", "-sigalg", "SHA256withRSA",
               "-digestalg", "SHA-256", str(target), alias]
        result = jdk._run_tool("jarsigner", cmd, env=env, timeout=TIMEOUT, disposable_signer=cert is not None)
        if "jar signed." not in result.splitlines():
            raise ValueError(f"{target.name}: jarsigner did not confirm signing")
    return cert


def process(args) -> None:
    if args.thumbprint is not None:
        if not re.fullmatch(r"[a-fA-F0-9]{40}", args.thumbprint):
            raise ValueError("Expected a 40-digit hexadecimal certificate thumbprint")
        args.thumbprint = args.thumbprint.lower()
    sources = jars(args.unsigned, args.version)
    signing = args.command == "sign"
    with tempfile.TemporaryDirectory(prefix=".pyloros-jars-", dir=args.signed.absolute().parent) as tmp:
        work = Path(tmp)
        # Rehearsal and verification never inherit signing credentials, JVM flags or user stores.
        env = {key: os.environ[key] for key in jdk.PASSTHROUGH_ENV_VARS if key in os.environ}
        env["HOME"] = str(work)
        staged = work / "signed" if signing else args.signed
        cert = sign(args, work, env.copy(), sources, staged) if signing else args.test_certificate
        pairs = list(zip(sources, jars(staged, args.version), strict=True))
        verify(pairs, work, env, cert, args.thumbprint)
        if signing:
            if cert is not None:
                with args.test_certificate.open("xb") as output:
                    output.write(cert.read_bytes())
            staged.replace(args.signed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("sign", "verify"):
        p = sub.add_parser(command)
        p.add_argument("--version", required=True)
        p.add_argument("--unsigned", type=Path, required=True)
        p.add_argument("--signed", type=Path, required=True)
        mode = p.add_mutually_exclusive_group(required=True)
        mode.add_argument("--thumbprint", help="Expected Certum signer SHA-1 thumbprint")
        mode.add_argument("--test-certificate", type=Path, help="Offline rehearsal public certificate")
        if command == "sign":
            p.add_argument("--pkcs11-lib", type=Path)
            p.add_argument("--pkcs11-sha256")
            p.add_argument("--cert-chain", type=Path)
            p.add_argument("--cert-chain-sha256")
    args = parser.parse_args(argv)
    try:
        process(args)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        sys.exit(f"JAR {args.command}: {exc}")
    mode = "disposable rehearsal" if args.test_certificate else "Certum"
    print(f"Verified eight {mode} JAR signatures and their original payloads.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
