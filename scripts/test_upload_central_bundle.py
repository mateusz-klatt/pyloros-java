"""Unit tests for scripts/upload_central_bundle.py."""

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile

sys.path.insert(0, str(Path(__file__).parent))
import upload_central_bundle as ucb


VERSION = "1.2.1"
DEPLOYMENT_ID = "12345678-1234-5678-1234-567812345678"


def _make_target_and_bundle(
    root: Path,
    version: str = VERSION,
    *,
    mutate_bundle_file: str | None = None,
    extra_bundle_entry: tuple[str, bytes] | None = None,
    md5_override: bytes | None = None,
) -> tuple[Path, Path]:
    target = root / "target"
    target.mkdir(parents=True, exist_ok=True)
    bundle = target / "central-publishing" / "central-bundle.zip"
    bundle.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"{ucb.GROUP_PATH}/{ucb.ARTIFACT_ID}/{version}/"
    with zipfile.ZipFile(bundle, "w") as zf:
        for name in ucb.expected_release_files(version):
            data = f"content-of-{name}".encode("utf-8")
            (target / name).write_bytes(data)
            zip_data = data + b"-mutated" if mutate_bundle_file == name else data
            zf.writestr(prefix + name, zip_data)
            md5_bytes = md5_override if md5_override is not None else hashlib.md5(data).hexdigest().encode("ascii")
            zf.writestr(prefix + name + ".md5", md5_bytes)
            zf.writestr(prefix + name + ".sha1", hashlib.sha1(data).hexdigest().encode("ascii"))
        if extra_bundle_entry is not None:
            zf.writestr(extra_bundle_entry[0], extra_bundle_entry[1])
    return target, bundle


class _StubServer:
    def __init__(self, handler_cls):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.base_url = f"http://{host}:{port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class UploadCentralBundleTest(unittest.TestCase):
    def test_stage_verifies_bundle_and_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, bundle = _make_target_and_bundle(root)
            out = root / "maven-release"
            checksums_sha, bundle_sha = ucb.stage_bundle(target, bundle, VERSION, out)
            self.assertEqual(len(checksums_sha), 64)
            self.assertEqual(len(bundle_sha), 64)
            manifest = ucb.verify_staged_release(
                out, checksums_sha, VERSION, bundle_zip=bundle, bundle_sha256=bundle_sha
            )
            self.assertEqual(len(manifest), 18)

            # Mutated bundle entry is rejected
            _, bad_bundle = _make_target_and_bundle(
                root / "m1", mutate_bundle_file=f"pyloros-{VERSION}.jar.asc"
            )
            with self.assertRaisesRegex(ValueError, "differs from target"):
                ucb.stage_bundle(root / "m1" / "target", bad_bundle, VERSION, root / "out1")

            # Extra unexpected entry is rejected
            _, extra_bundle = _make_target_and_bundle(
                root / "m2",
                extra_bundle_entry=(
                    f"{ucb.GROUP_PATH}/{ucb.ARTIFACT_ID}/{VERSION}/unexpected.jar",
                    b"evil",
                ),
            )
            with self.assertRaisesRegex(ValueError, "Unexpected extra file"):
                ucb.stage_bundle(root / "m2" / "target", extra_bundle, VERSION, root / "out2")

            # Bad, empty, or multi-token inner md5 checksum is rejected
            _, md5_bundle = _make_target_and_bundle(root / "m3", md5_override=b"0" * 32)
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                ucb.stage_bundle(root / "m3" / "target", md5_bundle, VERSION, root / "out3")

            _, empty_md5 = _make_target_and_bundle(root / "m4", md5_override=b"")
            with self.assertRaisesRegex(ValueError, "Malformed checksum file"):
                ucb.stage_bundle(root / "m4" / "target", empty_md5, VERSION, root / "out4")

            _, extra_tok_md5 = _make_target_and_bundle(root / "m5", md5_override=b"abcd  extra")
            with self.assertRaisesRegex(ValueError, "Malformed checksum file"):
                ucb.stage_bundle(root / "m5" / "target", extra_tok_md5, VERSION, root / "out5")

            # Mutated release file detected by post-check
            jar = out / f"pyloros-{VERSION}.jar"
            jar.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "Release file changed"):
                ucb.verify_staged_release(
                    out, checksums_sha, VERSION, bundle_zip=bundle, bundle_sha256=bundle_sha
                )

    def test_upload_sends_bundle_and_handles_states_and_timeouts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, bundle = _make_target_and_bundle(root)
            out = root / "maven-release"
            checksums_sha, bundle_sha = ucb.stage_bundle(target, bundle, VERSION, out)
            expected_auth = "Bearer " + base64.b64encode(b"tok-user:tok-pass").decode("ascii")

            state_script = [
                "PENDING",
                "DROP",
                "BADJSON",
                "ARRAYJSON",
                "INJECT_STATE",
                "VALIDATING",
                "PUBLISHING",
            ]
            seen: dict[str, object] = {"queries": [], "auth": [], "ua": [], "upload_status": 201}

            class PortalHandler(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(length) if length else b""
                    seen["auth"].append(self.headers.get("Authorization"))
                    seen["ua"].append(self.headers.get("User-Agent"))
                    parsed = urllib.parse.urlparse(self.path)
                    if parsed.path == "/upload":
                        seen["queries"].append(urllib.parse.parse_qs(parsed.query))
                        seen["uploaded_bytes"] = body
                        if seen["upload_status"] == 500:
                            self.send_response(500)
                            self.end_headers()
                            echo = f"reflected {self.headers.get('Authorization')} tok-user tok-pass"
                            self.wfile.write(json.dumps({"error": echo}).encode("utf-8"))
                            return
                        if seen["upload_status"] == 401:
                            self.send_response(401)
                            self.end_headers()
                            self.wfile.write(f"denied {self.headers.get('Authorization')}".encode("utf-8"))
                            return
                        self.send_response(201)
                        self.end_headers()
                        self.wfile.write(DEPLOYMENT_ID.encode("ascii"))
                    elif parsed.path == "/status":
                        state = state_script.pop(0) if len(state_script) > 1 else state_script[0]
                        if state == "DROP":
                            self.connection.close()
                            return
                        if state == "BADJSON":
                            self.send_response(200)
                            self.end_headers()
                            self.wfile.write(b"{truncated")
                            return
                        if state == "ARRAYJSON":
                            self.send_response(200)
                            self.end_headers()
                            self.wfile.write(b"[]")
                            return
                        if state == "INJECT_STATE":
                            self.send_response(200)
                            self.end_headers()
                            bad = f"EVIL\ninjected=1 {self.headers.get('Authorization')}"
                            self.wfile.write(json.dumps({"deploymentState": bad}).encode("utf-8"))
                            return
                        if state == "STATUS_403":
                            self.send_response(403)
                            self.end_headers()
                            self.wfile.write(b"forbidden")
                            return
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(json.dumps({"deploymentState": state}).encode("utf-8"))
                    else:
                        self.send_response(404)
                        self.end_headers()

            stub = _StubServer(PortalHandler)
            self.addCleanup(stub.close)

            gh_out = root / "gh_out.txt"
            summary = root / "summary.md"
            dep_id = ucb.upload_and_wait(
                bundle_zip=bundle,
                bundle_sha256=bundle_sha,
                release_dir=out,
                checksums_sha256=checksums_sha,
                version=VERSION,
                auto_publish=True,
                wait_until="validated",
                wait_max_time=10,
                poll_interval=1,
                api_base=stub.base_url,
                username="tok-user",
                password="tok-pass",
                github_output=gh_out,
                step_summary=summary,
            )
            self.assertEqual(dep_id, DEPLOYMENT_ID)
            self.assertTrue(all(a == expected_auth for a in seen["auth"]))
            self.assertTrue(all(ua == ucb.USER_AGENT for ua in seen["ua"]))
            self.assertEqual(seen["queries"][0]["publishingType"], ["AUTOMATIC"])
            self.assertIn(b"Content-Type: application/octet-stream\r\n\r\n", seen["uploaded_bytes"])
            self.assertIn(bundle.read_bytes(), seen["uploaded_bytes"])
            self.assertIn(f"deployment-id={DEPLOYMENT_ID}", gh_out.read_text(encoding="utf-8"))
            self.assertIn(DEPLOYMENT_ID, summary.read_text(encoding="utf-8"))

            # Reflected credentials in Portal errors are never leaked into diagnostics
            raw_token = base64.b64encode(b"tok-user:tok-pass").decode("ascii")
            for err_code in (500, 401):
                seen["upload_status"] = err_code
                with self.assertRaises(ValueError) as ctx:
                    ucb.upload_and_wait(
                        bundle_zip=bundle,
                        bundle_sha256=bundle_sha,
                        release_dir=out,
                        checksums_sha256=checksums_sha,
                        version=VERSION,
                        auto_publish=False,
                        wait_until="validated",
                        wait_max_time=5,
                        poll_interval=1,
                        api_base=stub.base_url,
                        username="tok-user",
                        password="tok-pass",
                    )
                msg = str(ctx.exception)
                self.assertNotIn(raw_token, msg)
                self.assertNotIn("tok-user", msg)
                self.assertNotIn("tok-pass", msg)
            seen["upload_status"] = 201

            # FAILED state fails closed immediately
            state_script[:] = ["FAILED"]
            with self.assertRaisesRegex(ValueError, "ended in state FAILED"):
                ucb.upload_and_wait(
                    bundle_zip=bundle,
                    bundle_sha256=bundle_sha,
                    release_dir=out,
                    checksums_sha256=checksums_sha,
                    version=VERSION,
                    auto_publish=False,
                    wait_until="validated",
                    wait_max_time=5,
                    poll_interval=1,
                    api_base=stub.base_url,
                    username="tok-user",
                    password="tok-pass",
                )

            # Strict timeout advises not re-running the upload job
            state_script[:] = ["VALIDATING"]
            with self.assertRaisesRegex(ValueError, "Do NOT run the upload job again"):
                ucb.upload_and_wait(
                    bundle_zip=bundle,
                    bundle_sha256=bundle_sha,
                    release_dir=out,
                    checksums_sha256=checksums_sha,
                    version=VERSION,
                    auto_publish=True,
                    wait_until="published",
                    wait_max_time=1,
                    poll_interval=1,
                    api_base=stub.base_url,
                    username="tok-user",
                    password="tok-pass",
                )

            # With allow_pending_timeout=True, accepted pending deployment hands off cleanly
            # to wait-maven-central so Re-run failed jobs never submits a second upload.
            state_script[:] = ["VALIDATING"]
            pending_out = root / "pending_out.txt"
            pending_id = ucb.upload_and_wait(
                bundle_zip=bundle,
                bundle_sha256=bundle_sha,
                release_dir=out,
                checksums_sha256=checksums_sha,
                version=VERSION,
                auto_publish=True,
                wait_until="validated",
                wait_max_time=1,
                poll_interval=1,
                api_base=stub.base_url,
                username="tok-user",
                password="tok-pass",
                allow_pending_timeout=True,
                github_output=pending_out,
            )
            self.assertEqual(pending_id, DEPLOYMENT_ID)
            self.assertIn("deployment-state=VALIDATING", pending_out.read_text(encoding="utf-8"))

            # With allow_pending_timeout=True, status 403 after an accepted deploymentId hands off
            # instead of failing the upload job, and never injects raw deploymentState into GITHUB_OUTPUT.
            state_script[:] = ["INJECT_STATE", "STATUS_403"]
            err_out = root / "err_out.txt"
            handoff_id = ucb.upload_and_wait(
                bundle_zip=bundle,
                bundle_sha256=bundle_sha,
                release_dir=out,
                checksums_sha256=checksums_sha,
                version=VERSION,
                auto_publish=True,
                wait_until="validated",
                wait_max_time=5,
                poll_interval=1,
                api_base=stub.base_url,
                username="tok-user",
                password="tok-pass",
                allow_pending_timeout=True,
                github_output=err_out,
            )
            self.assertEqual(handoff_id, DEPLOYMENT_ID)
            err_out_text = err_out.read_text(encoding="utf-8")
            self.assertIn("deployment-state=UNKNOWN", err_out_text)
            self.assertNotIn("injected=1", err_out_text)
            self.assertNotIn(raw_token, err_out_text)

            # Submit-only mode (--wait-until none) returns immediately after 201 without polling /status.
            submit_out = root / "submit_out.txt"
            status_calls_before = len(seen["auth"])
            submit_id = ucb.upload_and_wait(
                bundle_zip=bundle,
                bundle_sha256=bundle_sha,
                release_dir=out,
                checksums_sha256=checksums_sha,
                version=VERSION,
                auto_publish=False,
                wait_until="none",
                wait_max_time=5,
                poll_interval=1,
                api_base=stub.base_url,
                username="tok-user",
                password="tok-pass",
                github_output=submit_out,
            )
            self.assertEqual(submit_id, DEPLOYMENT_ID)
            self.assertEqual(len(seen["auth"]), status_calls_before + 1)
            self.assertIn("deployment-state=SUBMITTED", submit_out.read_text(encoding="utf-8"))

            # A failed summary write after 201 must not fail submission (avoiding duplicate upload on rerun).
            unwritable_summary = root / "summary_dir"
            unwritable_summary.mkdir()
            submit_id2 = ucb.upload_and_wait(
                bundle_zip=bundle,
                bundle_sha256=bundle_sha,
                release_dir=out,
                checksums_sha256=checksums_sha,
                version=VERSION,
                auto_publish=False,
                wait_until="none",
                wait_max_time=5,
                poll_interval=1,
                api_base=stub.base_url,
                username="tok-user",
                password="tok-pass",
                step_summary=unwritable_summary,
            )
            self.assertEqual(submit_id2, DEPLOYMENT_ID)

    def test_polling_enforces_single_wall_clock_deadline_on_slow_trickling_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, bundle = _make_target_and_bundle(root)
            out = root / "maven-release"
            checksums_sha, _ = ucb.stage_bundle(target, bundle, VERSION, out)
            stop_trickle = threading.Event()

            class SlowTrickleHandler(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Length", "100")
                    self.end_headers()
                    for _ in range(10):
                        if stop_trickle.is_set():
                            return
                        try:
                            self.wfile.write(b"x" * 10)
                            self.wfile.flush()
                        except OSError:
                            return
                        stop_trickle.wait(0.25)

            stub = _StubServer(SlowTrickleHandler)
            self.addCleanup(stop_trickle.set)
            self.addCleanup(stub.close)

            started = time.monotonic()
            with self.assertRaisesRegex(ValueError, "Timed out after 1s"):
                ucb.wait_repo1(
                    release_dir=out,
                    checksums_sha256=checksums_sha,
                    version=VERSION,
                    repo1_base=stub.base_url,
                    wait_max_time=1,
                    poll_interval=1,
                )
            elapsed = time.monotonic() - started
            stop_trickle.set()
            self.assertLess(elapsed, 1.5, f"Slow trickle exceeded 1s deadline: {elapsed:.2f}s")

    def test_wait_repo1_retries_404_verifies_digests_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, bundle = _make_target_and_bundle(root)
            out = root / "maven-release"
            checksums_sha, _ = ucb.stage_bundle(target, bundle, VERSION, out)
            prefix = f"/{ucb.GROUP_PATH}/{ucb.ARTIFACT_ID}/{VERSION}/"
            state = {"pom_drops": 1, "pom_misses": 1, "corrupt_jar": False, "ua": []}

            class Repo1Handler(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_GET(self):
                    state["ua"].append(self.headers.get("User-Agent"))
                    if not self.path.startswith(prefix):
                        self.send_response(404)
                        self.end_headers()
                        return
                    name = self.path[len(prefix):]
                    if name.endswith(".pom") and state["pom_drops"] > 0:
                        state["pom_drops"] -= 1
                        self.connection.close()
                        return
                    if name.endswith(".pom") and state["pom_misses"] > 0:
                        state["pom_misses"] -= 1
                        self.send_response(404)
                        self.end_headers()
                        return
                    file_path = out / name
                    if not file_path.is_file():
                        self.send_response(404)
                        self.end_headers()
                        return
                    data = file_path.read_bytes()
                    if state["corrupt_jar"] and name == f"pyloros-{VERSION}.jar":
                        data = b"corrupted"
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(data)

            stub = _StubServer(Repo1Handler)
            self.addCleanup(stub.close)

            ucb.wait_repo1(
                release_dir=out,
                checksums_sha256=checksums_sha,
                version=VERSION,
                repo1_base=stub.base_url,
                wait_max_time=10,
                poll_interval=1,
            )
            self.assertEqual(state["pom_drops"], 0)
            self.assertEqual(state["pom_misses"], 0)
            self.assertTrue(all(ua == ucb.USER_AGENT for ua in state["ua"]))

            state["corrupt_jar"] = True
            with self.assertRaisesRegex(ValueError, "digest mismatch on repo1"):
                ucb.wait_repo1(
                    release_dir=out,
                    checksums_sha256=checksums_sha,
                    version=VERSION,
                    repo1_base=stub.base_url,
                    wait_max_time=10,
                    poll_interval=1,
                )


if __name__ == "__main__":
    unittest.main()
