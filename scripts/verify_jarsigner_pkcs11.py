#!/usr/bin/env python3
"""One-off manual verification for signing JARs with jarsigner + ssign-pkcs11 (#44).

Never run this script in CI or in parallel with any live release signing job across
pyloros, pyloros-java, or pyloros-dotnet (all share one Certum SimplySign account).

Required environment variables (never passed on CLI argv):
  CERTUM_EMAIL  Certum SimplySign account email
  CERTUM_TOKEN  Current 6-digit one-time code
"""

import argparse
import base64
from collections.abc import Mapping
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile

DEFAULT_ALIAS = "Certum SimplySign (ssign)"
DEFAULT_TSA_URL = "http://time.certum.pl/"
DEFAULT_TIMEOUT_SECONDS = 180
# Minimum safe child environment variables forwarded to jarsigner / libssign_pkcs11.
PASSTHROUGH_ENV_VARS = ("HOME", "PATH", "JAVA_HOME", "LANG", "LC_ALL", "SystemRoot", "TEMP", "TMP")
JDK_LOCALE = ("-J-Duser.language=en", "-J-Duser.country=US")
WARNING_RE = re.compile(r"^\s*warnings?\s*:", re.IGNORECASE | re.MULTILINE)
PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----")


def _validate_tsa_url(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid TSA URL") from None
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.netloc.endswith(":")
        or port == 0
        or any(c in url for c in ("\\", "?", "#"))
        or not url.isprintable()
        or any(ch.isspace() for ch in url)
    ):
        raise ValueError("Invalid TSA URL (expected HTTP or HTTPS without credentials, query or fragment)")
    return url


def _validate_pkcs11_library(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"PKCS#11 module must be an existing regular file: {path}")
    resolved = path.resolve()
    raw = str(resolved)
    if any(ch in raw for ch in ("\n", "\r", "\x00", '"')):
        raise ValueError(f"Unsafe characters in PKCS#11 library path: {raw!r}")
    return resolved


def _validate_alias(alias: str) -> str:
    if not alias or len(alias) > 128 or not alias.isprintable() or alias != alias.strip() or alias.startswith("-"):
        raise ValueError("Invalid certificate alias")
    return alias


def _build_pkcs11_config(library_path: Path) -> str:
    # SunPKCS11 config syntax; quotes avoid whitespace parsing issues in paths.
    escaped = str(library_path).replace("\\", "\\\\")
    return f'name = ssign\nlibrary = "{escaped}"\nslotListIndex = 0\n'


def _prepare_cert_chain_pem(
    cert_chain: Path,
    work_dir: Path,
    *,
    keytool_bin: str,
    cfg_path: Path,
    alias: str,
    child_env: dict[str, str],
    timeout: int,
) -> Path:
    if cert_chain.is_symlink() or not cert_chain.is_file():
        raise ValueError(f"Certificate chain file must be an existing regular file: {cert_chain}")
    raw = cert_chain.read_bytes()
    if not raw:
        raise ValueError(f"Certificate chain file is empty: {cert_chain}")
    if b"-----BEGIN CERTIFICATE-----" in raw:
        pem_text = raw.decode("ascii")
    else:
        # Support raw DER intermediate such as ssign-core/src/certs/ccsca2021.der.
        b64 = base64.encodebytes(raw).decode("ascii")
        pem_text = f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n"

    # jarsigner -certchain requires the signer's leaf certificate FIRST followed by intermediates.
    # If the caller supplied only an intermediate (single PEM block), export the leaf via keytool.
    block_count = pem_text.count("-----BEGIN CERTIFICATE-----")
    if block_count == 1:
        if shutil.which(keytool_bin) is None and not Path(keytool_bin).is_file():
            raise ValueError(
                f"keytool executable not found ({keytool_bin!r}); needed to prepend leaf cert to "
                f"single-certificate intermediate {cert_chain.name}"
            )
        export_cmd = [
            keytool_bin,
            "-exportcert",
            "-rfc",
            "-keystore",
            "NONE",
            "-storetype",
            "PKCS11",
            "-storepass:env",
            "PYLOROS_PKCS11_PIN",
            "-addprovider",
            "SunPKCS11",
            "-providerArg",
            str(cfg_path),
            "-alias",
            alias,
        ]
        leaf_stdout = _run_tool("keytool", export_cmd, env=child_env, timeout=timeout)
        leaf_match = PEM_CERT_RE.search(leaf_stdout)
        if not leaf_match:
            raise ValueError("keytool -exportcert did not return a PEM leaf certificate on stdout")
        pem_text = leaf_match.group(0).strip() + "\n" + pem_text.strip() + "\n"

    out_pem = work_dir / "cert-chain.pem"
    out_pem.write_text(pem_text, encoding="ascii")
    return out_pem


def _create_probe_jar(path: Path, label: str) -> None:
    manifest = "Manifest-Version: 1.0\r\nCreated-By: pyloros-jarsigner-probe\r\n\r\n"
    entries = (("META-INF/MANIFEST.MF", manifest), (f"probe/{label}.txt", f"pyloros jarsigner probe ({label})\n"))
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in entries:
            # jarsigner warns about POSIX permissions because a JAR signature does not cover them.
            entry = zipfile.ZipInfo(name)
            entry.create_system = 0  # MS-DOS
            entry.external_attr = 0x20  # archive bit
            zf.writestr(entry, content, compress_type=zipfile.ZIP_DEFLATED)


def _copy_input_jar(jar: Path, directory: Path) -> Path:
    if jar.is_symlink() or not jar.is_file():
        raise ValueError("JAR must be an existing regular file")
    copy = directory / jar.name
    if copy.exists():
        raise ValueError("Duplicate JAR filename")
    shutil.copyfile(jar, copy)
    try:
        with zipfile.ZipFile(copy) as archive:
            names = archive.namelist()
            if not any(not n.endswith("/") for n in names) or len(names) != len(set(names)):
                raise ValueError("Empty JAR or duplicate entries")
    except zipfile.BadZipFile:
        raise ValueError("Invalid JAR format") from None
    return copy


def _build_child_env(env: Mapping[str, str], runtime_dir: Path) -> dict[str, str]:
    email = env.get("CERTUM_EMAIL", "").strip()
    token = env.get("CERTUM_TOKEN", "")
    if not email:
        raise ValueError("Set CERTUM_EMAIL in the environment before running this check")
    if not re.fullmatch(r"[0-9]{6}", token):
        raise ValueError("Set CERTUM_TOKEN to the current 6-digit code")

    child = {key: env[key] for key in PASSTHROUGH_ENV_VARS if key in env}
    child["CERTUM_EMAIL"] = email
    child["CERTUM_TOKEN"] = token
    child["XDG_RUNTIME_DIR"] = str(runtime_dir)
    # Dummy PKCS#11 PIN passed via env (never argv) so jarsigner never prompts on stdin.
    child["PYLOROS_PKCS11_PIN"] = "none"
    return child


def _run_tool(
    tool_name: str,
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: int,
    disposable_signer: bool = False,
) -> str:
    # The JVM can resolve user.home from the OS account instead of HOME.
    home = ["-J-Duser.home=" + env["HOME"]] if env.get("HOME") else []
    options = [*JDK_LOCALE, *home]
    if Path(cmd[0]).name in ("java", "java.exe"):
        options = [option.removeprefix("-J") for option in options]
    try:
        result = subprocess.run(
            [cmd[0], *options, *cmd[1:]],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ValueError(f"{tool_name} timed out after {timeout}s") from None
    # Provider diagnostics may contain account data. Never copy them into the error message.
    if result.returncode != 0:
        raise ValueError(f"{tool_name} exited with code {result.returncode}")
    # Offline rehearsals sign with a disposable self-signed certificate. Only the
    # expected signing diagnostic is permitted, never a verification warning.
    expected = disposable_signer and re.fullmatch(
        r"jar signed\.\s+Warning:\s+The signer's certificate is self-signed\.\s*", result.stdout
    )
    if (WARNING_RE.search(result.stdout) and not expected) or WARNING_RE.search(result.stderr):
        raise ValueError(f"{tool_name} emitted warnings")
    return result.stdout


def _resolve_sibling_keytool(jarsigner_bin: str) -> str:
    candidate = Path(jarsigner_bin)
    if candidate.parent != Path("."):
        sibling = candidate.with_name("keytool" + candidate.suffix)
        if sibling.is_file():
            return str(sibling)
    return "keytool"


def verify_jarsigner_pkcs11(
    *,
    pkcs11_lib: Path,
    jars: list[Path] | None = None,
    cert_chain: Path | None = None,
    tsa_url: str = DEFAULT_TSA_URL,
    alias: str = DEFAULT_ALIAS,
    jarsigner_bin: str = "jarsigner",
    keytool_bin: str | None = None,
    env: dict[str, str] | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> list[str]:
    lib_path = _validate_pkcs11_library(pkcs11_lib)
    safe_tsa = _validate_tsa_url(tsa_url)
    safe_alias = _validate_alias(alias)
    if timeout < 1:
        raise ValueError("timeout must be positive")
    if shutil.which(jarsigner_bin) is None and not Path(jarsigner_bin).is_file():
        raise ValueError(f"jarsigner executable not found: {jarsigner_bin!r}")
    resolved_keytool = keytool_bin or _resolve_sibling_keytool(jarsigner_bin)

    source_env = os.environ if env is None else env
    with tempfile.TemporaryDirectory(prefix="pyloros-jarsigner-probe-") as tmp_str:
        work_dir = Path(tmp_str)
        os.chmod(work_dir, 0o700)
        runtime_dir = work_dir / "xdg-runtime"
        runtime_dir.mkdir(mode=0o700)
        (runtime_dir / "ssign").mkdir(mode=0o700)

        child_env = _build_child_env(source_env, runtime_dir)
        verify_env = {key: child_env[key] for key in PASSTHROUGH_ENV_VARS if key in child_env}
        cfg_path = work_dir / "pkcs11.cfg"
        cfg_path.write_text(_build_pkcs11_config(lib_path), encoding="utf-8")
        os.chmod(cfg_path, 0o600)

        # Check all inputs before keytool opens a session that may consume the one-time code.
        jars_dir = work_dir / "jars"
        jars_dir.mkdir(mode=0o700)
        target_jars = [_copy_input_jar(jar, jars_dir) for jar in jars or []]
        if not target_jars:
            for idx in (1, 2):
                probe = jars_dir / f"probe-{idx}.jar"
                _create_probe_jar(probe, f"jar-{idx}")
                target_jars.append(probe)

        chain_pem = (
            _prepare_cert_chain_pem(
                cert_chain,
                work_dir,
                keytool_bin=resolved_keytool,
                cfg_path=cfg_path,
                alias=safe_alias,
                child_env=child_env,
                timeout=timeout,
            )
            if cert_chain is not None
            else None
        )

        verified_names: list[str] = []
        for jar_path in target_jars:
            sign_cmd = [
                jarsigner_bin,
                "-keystore",
                "NONE",
                "-storetype",
                "PKCS11",
                "-storepass:env",
                "PYLOROS_PKCS11_PIN",
                "-addprovider",
                "SunPKCS11",
                "-providerArg",
                str(cfg_path),
                "-sigalg",
                "SHA256withRSA",
                "-digestalg",
                "SHA-256",
                "-tsa",
                safe_tsa,
            ]
            if chain_pem is not None:
                sign_cmd.extend(["-certchain", str(chain_pem)])
            sign_cmd.extend([str(jar_path), safe_alias])

            sign_out = _run_tool("jarsigner", sign_cmd, env=child_env, timeout=timeout)
            if "jar signed." not in sign_out.splitlines():
                raise ValueError("jarsigner did not report a successful signature")

            verify_cmd = [jarsigner_bin, "-verify", "-strict", str(jar_path)]
            verify_out = _run_tool("jarsigner -verify -strict", verify_cmd, env=verify_env, timeout=timeout)
            if "jar verified." not in verify_out.splitlines():
                raise ValueError("jarsigner -verify -strict did not report a verified JAR")
            verified_names.append(jar_path.name)

    return verified_names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--pkcs11-lib",
        type=Path,
        required=True,
        help="Path to libssign_pkcs11.so / libssign_pkcs11.dylib / ssign_pkcs11.dll",
    )
    parser.add_argument(
        "--cert-chain",
        type=Path,
        default=None,
        help="Optional PEM or DER intermediate certificate (e.g. ssign-core/src/certs/ccsca2021.der)",
    )
    parser.add_argument("--tsa", default=DEFAULT_TSA_URL, help=f"RFC 3161 TSA URL (default: {DEFAULT_TSA_URL})")
    parser.add_argument("--alias", default=DEFAULT_ALIAS, help=f"PKCS#11 alias (default: {DEFAULT_ALIAS!r})")
    parser.add_argument("--jarsigner", default="jarsigner", help="Path to JDK 17+ jarsigner executable")
    parser.add_argument("--keytool", default=None, help="Path to JDK 17+ keytool executable (defaults to sibling of jarsigner)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument(
        "--jars",
        type=Path,
        nargs="+",
        default=None,
        help="Optional JARs to sign (tested on temporary copies); defaults to two disposable probe JARs",
    )
    args = parser.parse_args(argv)

    try:
        verified = verify_jarsigner_pkcs11(
            pkcs11_lib=args.pkcs11_lib,
            jars=args.jars,
            cert_chain=args.cert_chain,
            tsa_url=args.tsa,
            alias=args.alias,
            jarsigner_bin=args.jarsigner,
            keytool_bin=args.keytool,
            timeout=args.timeout,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as err:
        sys.exit(f"jarsigner pkcs11 check: {err}")

    print(
        f"Verified jarsigner + ssign-pkcs11 (-verify -strict) across {len(verified)} JAR(s): "
        f"{', '.join(verified)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
