#!/usr/bin/env python3
"""Stage, upload, and wait for a signed Maven Central bundle without losing files.

stage:      verify that target/central-publishing/central-bundle.zip matches the
            signed release files in target/ byte for byte, copy the signed files
            and checksums.txt to an output directory, and emit their SHA-256 digests.
upload:     re-verify the bundle and release directory, upload the exact bundle zip
            to Sonatype Central Portal, wait for validation (or publication), and
            re-verify that the files on disk did not change.
wait-repo1: poll repo1.maven.org without credentials or re-upload until every file
            in checksums.txt is served with the exact expected SHA-256 digest.
"""

import argparse
import base64
import hashlib
import http.client
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

GROUP_PATH = "ie/klatt/pyloros"
ARTIFACT_ID = "pyloros"
CENTRAL_API_BASE = "https://central.sonatype.com/api/v1/publisher"
REPO1_BASE = "https://repo1.maven.org/maven2"
PLATFORMS = (
    "linux-x86_64",
    "linux-aarch64",
    "macos-aarch64",
    "macos-x86_64",
    "windows-x86_64",
)
CHECKSUM_ALGORITHMS = {
    ".md5": "md5",
    ".sha1": "sha1",
    ".sha256": "sha256",
    ".sha512": "sha512",
}
VALIDATED_STATES = frozenset({"VALIDATED", "PUBLISHING", "PUBLISHED"})
FAILED_STATES = frozenset({"FAILED", "DROPPED"})
KNOWN_STATES = VALIDATED_STATES | FAILED_STATES | frozenset({"PENDING", "VALIDATING"})
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HTTP_TIMEOUT_SECONDS = 60
UPLOAD_TIMEOUT_SECONDS = 180
USER_AGENT = "pyloros-java-release"


def expected_release_files(version: str) -> list[str]:
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"Invalid Maven version: {version!r}")
    base = f"{ARTIFACT_ID}-{version}"
    artifacts = [
        f"{base}.pom",
        f"{base}.jar",
        f"{base}-sources.jar",
        f"{base}-javadoc.jar",
        *(f"{base}-natives-{platform}.jar" for platform in PLATFORMS),
    ]
    files = [name for artifact in artifacts for name in (artifact, f"{artifact}.asc")]
    return sorted(files)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def require_regular_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"{label} must be a non-empty regular file: {path}")


def require_sha256(value: str, label: str) -> str:
    if not SHA256_RE.fullmatch(value):
        raise ValueError(f"Invalid {label} SHA-256: {value!r}")
    return value


def parse_checksums(path: Path) -> dict[str, str]:
    require_regular_file(path, "checksums.txt")
    entries: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        parts = raw.split("  ", maxsplit=1)
        if len(parts) != 2 or not SHA256_RE.fullmatch(parts[0]):
            raise ValueError(f"Malformed checksum line in {path}: {raw!r}")
        digest, name = parts
        if name in entries or "/" in name or "\\" in name or ".." in name:
            raise ValueError(f"Invalid filename in {path}: {name!r}")
        entries[name] = digest
    return entries


def _verify_bundle_zip_bytes(
    bundle_bytes: bytes,
    bundle_name: str,
    version: str,
    expected_files: dict[str, bytes],
) -> None:
    expected = sorted(expected_files)
    expected_set = set(expected)
    prefix = f"{GROUP_PATH}/{ARTIFACT_ID}/{version}/"
    with zipfile.ZipFile(io.BytesIO(bundle_bytes), "r") as zf:
        raw_names = zf.namelist()
        if len(raw_names) != len(set(raw_names)):
            raise ValueError(f"Duplicate entries in {bundle_name}")
        file_entries: dict[str, bytes] = {}
        for entry in raw_names:
            if entry.startswith("/") or entry.startswith("\\") or ".." in PurePosixPath(entry).parts:
                raise ValueError(f"Unsafe entry path {entry!r} in {bundle_name}")
            if entry.endswith("/"):
                continue
            if not entry.startswith(prefix):
                raise ValueError(f"Unexpected entry outside {prefix}: {entry!r}")
            rel = entry[len(prefix):]
            if "/" in rel:
                raise ValueError(f"Unexpected nested entry in {bundle_name}: {entry!r}")
            file_entries[rel] = zf.read(entry)

    missing = sorted(expected_set - set(file_entries))
    if missing:
        raise ValueError(f"Central bundle zip missing signed files: {missing}")

    for name in expected:
        if file_entries[name] != expected_files[name]:
            raise ValueError(f"Central bundle entry differs from target/{name}")

    for rel, data in file_entries.items():
        if rel in expected_set:
            continue
        matched = False
        for ext, algo in CHECKSUM_ALGORITHMS.items():
            if rel.endswith(ext) and rel[:-len(ext)] in expected_set:
                base_name = rel[:-len(ext)]
                actual_digest = hashlib.new(algo, expected_files[base_name]).hexdigest()
                try:
                    parts = data.decode("ascii").strip().split()
                except UnicodeDecodeError as exc:
                    raise ValueError(f"Non-ASCII checksum file inside {bundle_name}: {rel}") from exc
                if len(parts) != 1:
                    raise ValueError(f"Malformed checksum file inside {bundle_name}: {rel}")
                recorded_digest = parts[0].lower()
                if recorded_digest != actual_digest:
                    raise ValueError(
                        f"Checksum mismatch inside {bundle_name} for {rel}: "
                        f"expected {actual_digest}, got {recorded_digest}"
                    )
                matched = True
                break
        if not matched:
            raise ValueError(f"Unexpected extra file in {bundle_name}: {rel!r}")


def stage_bundle(target_dir: Path, bundle_zip: Path, version: str, out_dir: Path) -> tuple[str, str]:
    expected = expected_release_files(version)
    require_regular_file(bundle_zip, "Central bundle zip")

    target_bytes: dict[str, bytes] = {}
    for name in expected:
        path = target_dir / name
        require_regular_file(path, f"Release file {name}")
        target_bytes[name] = path.read_bytes()

    bundle_bytes = bundle_zip.read_bytes()
    _verify_bundle_zip_bytes(bundle_bytes, bundle_zip.name, version, target_bytes)

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, mode=0o755)

    checksum_lines = []
    for name in expected:
        dest = out_dir / name
        dest.write_bytes(target_bytes[name])
        checksum_lines.append(f"{sha256_bytes(target_bytes[name])}  {name}")

    checksums_bytes = ("\n".join(checksum_lines) + "\n").encode("utf-8")
    (out_dir / "checksums.txt").write_bytes(checksums_bytes)
    return sha256_bytes(checksums_bytes), sha256_bytes(bundle_bytes)


def verify_staged_release(
    release_dir: Path,
    checksums_sha256: str,
    version: str,
    *,
    bundle_zip: Path | None = None,
    bundle_sha256: str | None = None,
) -> dict[str, str]:
    expected = expected_release_files(version)
    want_checksums_sha = require_sha256(checksums_sha256, "checksums.txt")
    checksums_path = release_dir / "checksums.txt"
    actual_checksums_sha = sha256_file(checksums_path)
    if actual_checksums_sha != want_checksums_sha:
        raise ValueError(
            f"checksums.txt changed: expected {want_checksums_sha}, got {actual_checksums_sha}"
        )

    actual_names = sorted(p.name for p in release_dir.iterdir())
    expected_names = sorted([*expected, "checksums.txt"])
    if actual_names != expected_names:
        raise ValueError(
            f"Release directory inventory changed: expected {expected_names}, got {actual_names}"
        )

    manifest = parse_checksums(checksums_path)
    if sorted(manifest) != expected:
        raise ValueError("checksums.txt file list does not match expected release files")

    for name, expected_digest in manifest.items():
        file_path = release_dir / name
        require_regular_file(file_path, name)
        actual_digest = sha256_file(file_path)
        if actual_digest != expected_digest:
            raise ValueError(f"Release file changed ({name}): expected {expected_digest}, got {actual_digest}")

    if bundle_zip is not None or bundle_sha256 is not None:
        if bundle_zip is None or bundle_sha256 is None:
            raise ValueError("bundle_zip and bundle_sha256 must be provided together")
        want_bundle_sha = require_sha256(bundle_sha256, "bundle")
        require_regular_file(bundle_zip, "Central bundle zip")
        actual_bundle_sha = sha256_file(bundle_zip)
        if actual_bundle_sha != want_bundle_sha:
            raise ValueError(
                f"Central bundle zip changed: expected {want_bundle_sha}, got {actual_bundle_sha}"
            )

    return manifest


def _auth_header(username: str, password: str) -> tuple[str, tuple[str, ...]]:
    if not username or not password:
        raise ValueError("MAVEN_CENTRAL_USERNAME and MAVEN_CENTRAL_PASSWORD must be non-empty")
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Bearer {token}", (token, username, password)


def _redact_secrets(text: str, secrets_to_mask: tuple[str, ...]) -> str:
    redacted = text
    for secret in secrets_to_mask:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _sanitize_portal_error(status: int, resp_body: bytes, secrets_to_mask: tuple[str, ...]) -> str:
    if status in {401, 403}:
        return "authentication or authorization rejected"
    try:
        parsed = json.loads(resp_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return f"non-JSON error response ({len(resp_body)} bytes)"
    if not isinstance(parsed, dict):
        return f"unexpected JSON error payload ({len(resp_body)} bytes)"
    summary = {
        key: parsed[key]
        for key in ("error", "message", "deploymentState", "errors")
        if key in parsed
    }
    if not summary:
        return f"JSON error response without known diagnostic keys ({len(resp_body)} bytes)"
    return _redact_secrets(json.dumps(summary, ensure_ascii=True), secrets_to_mask)[:300]


def _build_multipart_body(field_name: str, filename: str, payload: bytes) -> tuple[bytes, str]:
    boundary = f"pyloros-{secrets.token_hex(16)}"
    body = b"".join(
        [
            f"--{boundary}\r\n".encode("ascii"),
            (
                f'Content-Disposition: form-data; name="{field_name}"; '
                f'filename="{filename}"\r\n'
            ).encode("ascii"),
            b"Content-Type: application/octet-stream\r\n\r\n",
            payload,
            f"\r\n--{boundary}--\r\n".encode("ascii"),
        ]
    )
    return body, f"multipart/form-data; boundary={boundary}"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"Unexpected HTTP {code} redirect from {req.full_url}")


def _read_bounded(stream, deadline: float | None) -> bytes:
    chunks: list[bytes] = []
    read_fn = getattr(stream, "read1", stream.read)
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP response exceeded deadline")
            fp = getattr(stream, "fp", None)
            fp = getattr(fp, "fp", fp)
            raw_sock = getattr(fp, "raw", None)
            sock = getattr(raw_sock, "_sock", None)
            if sock is not None and hasattr(sock, "settimeout"):
                sock.settimeout(remaining)
        chunk = read_fn(65536)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    deadline: float | None = None,
    allow_redirects: bool = False,
) -> tuple[int, bytes]:
    eff_timeout = float(timeout)
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP request exceeded deadline")
        eff_timeout = min(eff_timeout, remaining)

    def _perform() -> tuple[int, bytes]:
        req_headers = {"User-Agent": USER_AGENT, **(headers or {})}
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        opener = (
            urllib.request.build_opener()
            if allow_redirects
            else urllib.request.build_opener(_NoRedirectHandler())
        )
        try:
            with opener.open(req, timeout=eff_timeout) as resp:
                return resp.status, _read_bounded(resp, deadline)
        except urllib.error.HTTPError as err:
            with err:
                body = _read_bounded(err, deadline)
            return err.code, body

    if deadline is None:
        return _perform()

    result: list[tuple[int, bytes]] = []
    error: list[BaseException] = []
    done = threading.Event()

    def _worker() -> None:
        try:
            result.append(_perform())
        except BaseException as exc:
            error.append(exc)
        finally:
            done.set()

    worker = threading.Thread(target=_worker, daemon=True)
    worker.start()
    remaining = max(0.0, deadline - time.monotonic())
    if not done.wait(remaining):
        raise TimeoutError("HTTP request exceeded wall-clock deadline")
    if error:
        raise error[0]
    return result[0]


def _append_file(path: Path | None, text: str, *, best_effort: bool = False) -> None:
    if path is None:
        return
    try:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(text)
    except OSError as exc:
        if not best_effort:
            raise
        print(f"::warning::Failed writing {path.name} ({type(exc).__name__}); continuing.")


def upload_and_wait(
    *,
    bundle_zip: Path,
    bundle_sha256: str,
    release_dir: Path,
    checksums_sha256: str,
    version: str,
    auto_publish: bool,
    wait_until: str,
    wait_max_time: int,
    poll_interval: int,
    api_base: str,
    username: str,
    password: str,
    allow_pending_timeout: bool = False,
    github_output: Path | None = None,
    step_summary: Path | None = None,
) -> str:
    if wait_until not in {"none", "validated", "published"}:
        raise ValueError(f"Unsupported wait_until state: {wait_until!r}")
    if wait_max_time < 1:
        raise ValueError("wait_max_time must be positive")
    if poll_interval < 1:
        raise ValueError("poll_interval must be positive")

    manifest = verify_staged_release(release_dir, checksums_sha256, version)
    want_bundle_sha = require_sha256(bundle_sha256, "bundle")
    require_regular_file(bundle_zip, "Central bundle zip")
    bundle_bytes = bundle_zip.read_bytes()
    actual_bundle_sha = sha256_bytes(bundle_bytes)
    if actual_bundle_sha != want_bundle_sha:
        raise ValueError(
            f"Central bundle zip changed: expected {want_bundle_sha}, got {actual_bundle_sha}"
        )
    staged_bytes = {name: (release_dir / name).read_bytes() for name in manifest}
    _verify_bundle_zip_bytes(bundle_bytes, bundle_zip.name, version, staged_bytes)

    auth, secrets_to_mask = _auth_header(username, password)
    publishing_type = "AUTOMATIC" if auto_publish else "USER_MANAGED"
    deployment_name = f"ie.klatt.pyloros:{ARTIFACT_ID}:{version}"
    query = urllib.parse.urlencode({"name": deployment_name, "publishingType": publishing_type})
    upload_url = f"{api_base.rstrip('/')}/upload?{query}"

    # Build the HTTP multipart body from the exact verified in-memory bundle_bytes buffer.
    body, content_type = _build_multipart_body("bundle", bundle_zip.name, bundle_bytes)
    upload_deadline = time.monotonic() + UPLOAD_TIMEOUT_SECONDS
    try:
        status, resp_body = _http_request(
            "POST",
            upload_url,
            headers={"Authorization": auth, "Content-Type": content_type},
            data=body,
            timeout=UPLOAD_TIMEOUT_SECONDS,
            deadline=upload_deadline,
        )
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        raise ValueError(
            f"Central Portal upload failed before a deploymentId was received ({type(exc).__name__}). "
            "Check Sonatype Central Portal for any accepted deployment before re-running; "
            "the signed files and checksums.txt are already preserved in the maven-release artifact."
        ) from exc
    if status < 200 or status >= 300:
        detail = _sanitize_portal_error(status, resp_body, secrets_to_mask)
        raise ValueError(f"Central Portal upload failed (HTTP {status}): {detail}")

    deployment_id = resp_body.decode("utf-8", errors="replace").strip().strip('"')
    if not UUID_RE.fullmatch(deployment_id):
        raise ValueError(
            f"Central Portal returned HTTP {status} with an unexpected deploymentId format "
            f"({len(resp_body)} bytes). Check Sonatype Central Portal for any accepted "
            "deployment before re-running; the signed files and checksums.txt are already "
            "preserved in the maven-release artifact."
        )

    print(f"Uploaded bundle to Central Portal: deploymentId={deployment_id} ({publishing_type})")
    _append_file(github_output, f"deployment-id={deployment_id}\n", best_effort=True)
    _append_file(
        step_summary,
        f"\nCentral Portal deployment `{deployment_id}` (`{publishing_type}`) — inspect at "
        "https://central.sonatype.com/publishing/deployments.\n",
        best_effort=True,
    )

    if wait_until == "none":
        _append_file(github_output, "deployment-state=SUBMITTED\n", best_effort=True)
        return deployment_id

    status_url = f"{api_base.rstrip('/')}/status?{urllib.parse.urlencode({'id': deployment_id})}"
    deadline = time.monotonic() + wait_max_time
    last_state = "UNKNOWN"
    reached_target = False
    handed_off = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            code, payload = _http_request(
                "POST",
                status_url,
                headers={"Authorization": auth},
                data=b"",
                timeout=HTTP_TIMEOUT_SECONDS,
                deadline=deadline,
            )
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            print(
                f"Transient network error checking Central Portal deployment {deployment_id} "
                f"({type(exc).__name__}); retrying..."
            )
            code, payload = 0, b""

        if 200 <= code < 300:
            try:
                parsed = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                print(
                    f"Transient malformed status body for deployment {deployment_id} "
                    f"({type(exc).__name__}); retrying..."
                )
                parsed = None
            if parsed is not None and not isinstance(parsed, dict):
                print(
                    f"Transient non-object status JSON for deployment {deployment_id} "
                    f"({type(parsed).__name__}); retrying..."
                )
                parsed = None
            if parsed is not None:
                raw_state = parsed.get("deploymentState")
                if isinstance(raw_state, str) and raw_state in KNOWN_STATES:
                    state = raw_state
                else:
                    print(
                        f"Central Portal deployment {deployment_id} returned an unexpected "
                        "deploymentState value; treating as UNKNOWN"
                    )
                    state = "UNKNOWN"
                if state != last_state:
                    print(f"Central Portal deployment {deployment_id} state: {state}")
                    last_state = state
                if state in FAILED_STATES:
                    errors = _redact_secrets(
                        json.dumps(parsed.get("errors"), ensure_ascii=True), secrets_to_mask
                    )[:300]
                    raise ValueError(
                        f"Central Portal deployment {deployment_id} ended in state {state}: {errors}"
                    )
                if time.monotonic() <= deadline:
                    if wait_until == "validated" and state in VALIDATED_STATES:
                        reached_target = True
                        break
                    if wait_until == "published" and state == "PUBLISHED":
                        reached_target = True
                        break
        elif code in {401, 403, 404}:
            detail = _sanitize_portal_error(code, payload, secrets_to_mask)
            if allow_pending_timeout:
                print(
                    f"::warning::Central Portal accepted deployment {deployment_id} before "
                    f"status polling returned HTTP {code} ({detail}); handing off to "
                    "wait-maven-central so Re-run failed jobs never uploads a second bundle."
                )
                _append_file(
                    step_summary,
                    f"\nCentral Portal status polling returned HTTP {code} after deployment "
                    f"`{deployment_id}` was accepted; downstream `Wait for Maven Central "
                    "publication` will verify `repo1.maven.org` without re-uploading.\n",
                )
                handed_off = True
                break
            raise ValueError(
                f"Central Portal status check failed for deployment {deployment_id} "
                f"(HTTP {code}): {detail}"
            )
        elif code != 0:
            print(f"Transient Central Portal status response (HTTP {code}); retrying...")

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(float(poll_interval), remaining))

    if not reached_target and not handed_off:
        if allow_pending_timeout:
            print(
                f"::warning::Central Portal accepted deployment {deployment_id} "
                f"(last state: {last_state}) and validation is still in progress after "
                f"{wait_max_time}s; handing off to wait-maven-central so Re-run failed jobs "
                "never uploads a second bundle."
            )
            _append_file(
                step_summary,
                f"\nCentral Portal validation was still `{last_state}` after {wait_max_time}s; "
                "downstream `Wait for Maven Central publication` will verify `repo1.maven.org` "
                "without re-uploading.\n",
            )
        else:
            raise ValueError(
                f"Timed out after {wait_max_time}s waiting for Central Portal deployment "
                f"{deployment_id} to reach {wait_until!r} (last state: {last_state}). "
                "Do NOT run the upload job again; check Central Portal and repo1.maven.org first. "
                "The signed files and checksums.txt are preserved in the maven-release workflow artifact."
            )

    _append_file(github_output, f"deployment-state={last_state}\n", best_effort=True)
    verify_staged_release(
        release_dir,
        checksums_sha256,
        version,
        bundle_zip=bundle_zip,
        bundle_sha256=bundle_sha256,
    )
    print(f"Verified staged release files remained unchanged after upload ({deployment_id})")
    return deployment_id


def wait_repo1(
    *,
    release_dir: Path,
    checksums_sha256: str,
    version: str,
    repo1_base: str,
    wait_max_time: int,
    poll_interval: int,
) -> None:
    if wait_max_time < 1:
        raise ValueError("wait_max_time must be positive")
    if poll_interval < 1:
        raise ValueError("poll_interval must be positive")

    manifest = verify_staged_release(release_dir, checksums_sha256, version)
    base_url = f"{repo1_base.rstrip('/')}/{GROUP_PATH}/{ARTIFACT_ID}/{version}"
    pom_name = f"{ARTIFACT_ID}-{version}.pom"
    verified: set[str] = set()
    deadline = time.monotonic() + wait_max_time

    while len(verified) < len(manifest):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        pending = [pom_name] if pom_name not in verified else sorted(set(manifest) - verified)
        missing_any = False
        for name in pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            url = f"{base_url}/{name}"
            try:
                code, payload = _http_request(
                    "GET", url, timeout=HTTP_TIMEOUT_SECONDS, deadline=deadline
                )
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                print(
                    f"Transient network error fetching {name} from {repo1_base} "
                    f"({type(exc).__name__}); retrying..."
                )
                missing_any = True
                break
            if code == 404:
                missing_any = True
                break
            if code != 200:
                print(f"Transient HTTP {code} fetching {name} from {repo1_base}; retrying...")
                missing_any = True
                break
            if time.monotonic() > deadline:
                break
            actual_sha = sha256_bytes(payload)
            expected_sha = manifest[name]
            if actual_sha != expected_sha:
                raise ValueError(
                    f"Published file digest mismatch on repo1 for {name}: "
                    f"expected {expected_sha}, got {actual_sha}"
                )
            verified.add(name)
            print(f"Verified on repo1: {name}")

        if len(verified) == len(manifest):
            print(f"All {len(verified)} files verified on {base_url}")
            return

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if missing_any:
            time.sleep(min(float(poll_interval), remaining))

    remaining_files = sorted(set(manifest) - verified)
    raise ValueError(
        f"Timed out after {wait_max_time}s waiting for {len(remaining_files)} file(s) on "
        f"{base_url} (missing: {remaining_files[:5]}). "
        "Do NOT re-run the upload job; check Central Portal and repo1.maven.org, then "
        "use 'Re-run failed jobs' once Maven Central finishes publishing."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    stage_p = subparsers.add_parser("stage")
    stage_p.add_argument("--target", type=Path, required=True)
    stage_p.add_argument("--bundle", type=Path, required=True)
    stage_p.add_argument("--version", required=True)
    stage_p.add_argument("--out", type=Path, required=True)
    stage_p.add_argument("--github-output", type=Path, default=None)

    upload_p = subparsers.add_parser("upload")
    upload_p.add_argument("--bundle", type=Path, required=True)
    upload_p.add_argument("--bundle-sha256", required=True)
    upload_p.add_argument("--release-dir", type=Path, required=True)
    upload_p.add_argument("--checksums-sha256", required=True)
    upload_p.add_argument("--version", required=True)
    upload_p.add_argument("--auto-publish", choices=("true", "false"), required=True)
    upload_p.add_argument("--wait-until", choices=("none", "validated", "published"), default="none")
    upload_p.add_argument("--wait-max-time", type=int, default=3600)
    upload_p.add_argument("--poll-interval", type=int, default=10)
    upload_p.add_argument("--allow-pending-timeout", action="store_true")
    upload_p.add_argument("--api-base", default=CENTRAL_API_BASE)
    upload_p.add_argument("--github-output", type=Path, default=None)
    upload_p.add_argument("--step-summary", type=Path, default=None)

    wait_p = subparsers.add_parser("wait-repo1")
    wait_p.add_argument("--release-dir", type=Path, required=True)
    wait_p.add_argument("--checksums-sha256", required=True)
    wait_p.add_argument("--version", required=True)
    wait_p.add_argument("--wait-max-time", type=int, default=3600)
    wait_p.add_argument("--poll-interval", type=int, default=30)
    wait_p.add_argument("--repo1-base", default=REPO1_BASE)

    args = parser.parse_args(argv)
    try:
        if args.command == "stage":
            checksums_sha, bundle_sha = stage_bundle(
                args.target, args.bundle, args.version, args.out
            )
            _append_file(
                args.github_output,
                f"checksums-sha256={checksums_sha}\nbundle-sha256={bundle_sha}\n",
            )
            print(f"Staged {len(expected_release_files(args.version))} files into {args.out}")
            print(f"checksums-sha256={checksums_sha}")
            print(f"bundle-sha256={bundle_sha}")
            return 0

        if args.command == "upload":
            upload_and_wait(
                bundle_zip=args.bundle,
                bundle_sha256=args.bundle_sha256,
                release_dir=args.release_dir,
                checksums_sha256=args.checksums_sha256,
                version=args.version,
                auto_publish=args.auto_publish == "true",
                wait_until=args.wait_until,
                wait_max_time=args.wait_max_time,
                poll_interval=args.poll_interval,
                allow_pending_timeout=args.allow_pending_timeout,
                api_base=args.api_base,
                username=os.environ.get("MAVEN_CENTRAL_USERNAME", ""),
                password=os.environ.get("MAVEN_CENTRAL_PASSWORD", ""),
                github_output=args.github_output,
                step_summary=args.step_summary,
            )
            return 0

        wait_repo1(
            release_dir=args.release_dir,
            checksums_sha256=args.checksums_sha256,
            version=args.version,
            repo1_base=args.repo1_base,
            wait_max_time=args.wait_max_time,
            poll_interval=args.poll_interval,
        )
        return 0
    except (OSError, ValueError, zipfile.BadZipFile, json.JSONDecodeError) as error:
        sys.exit(f"central bundle: {error}")


if __name__ == "__main__":
    raise SystemExit(main())
