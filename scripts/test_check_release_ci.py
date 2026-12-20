"""Unit tests for scripts/check_release_ci.py."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
import threading
import unittest
import urllib.parse

sys.path.insert(0, str(Path(__file__).parent))
import check_release_ci as crc


COMMIT_SHA = "9b4eed5e269cf67140f3b235f9adf68d28a96311"
REPO = "mateusz-klatt/pyloros-java"
ATTEMPT_JOBS_RE = re.compile(
    rf"^/repos/{re.escape(REPO)}/actions/runs/(\d+)/attempts/(\d+)/jobs$"
)


def _green_jobs() -> list[dict]:
    return [
        {"name": name, "status": "completed", "conclusion": "success"}
        for name in sorted(crc.REQUIRED_CI_JOBS)
    ]


def _make_run(
    run_id: int,
    run_number: int,
    *,
    run_attempt: int = 1,
    head_sha: str = COMMIT_SHA,
    head_branch: str = "master",
    event: str = "push",
    path: str = crc.DEFAULT_WORKFLOW_PATH,
    status: str = "completed",
    conclusion: str | None = "success",
) -> dict:
    return {
        "id": run_id,
        "run_number": run_number,
        "run_attempt": run_attempt,
        "head_sha": head_sha,
        "head_branch": head_branch,
        "event": event,
        "path": path,
        "status": status,
        "conclusion": conclusion,
        "html_url": f"https://github.com/{REPO}/actions/runs/{run_id}",
    }


class _StubGitHubApi:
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


class CheckReleaseCiTest(unittest.TestCase):
    def _start_stub(self, state: dict) -> _StubGitHubApi:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                state.setdefault("auth", []).append(self.headers.get("Authorization"))
                state.setdefault("ua", []).append(self.headers.get("User-Agent"))
                if state.get("redirect"):
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/steal")
                    self.end_headers()
                    return

                parsed = urllib.parse.urlparse(self.path)
                params = urllib.parse.parse_qs(parsed.query)
                page = int(params.get("page", ["1"])[0])
                per_page = int(params.get("per_page", ["100"])[0])

                if parsed.path == f"/repos/{REPO}/actions/workflows/ci.yml/runs":
                    if page == 1:
                        state["runs_calls"] = state.get("runs_calls", 0) + 1
                    runs_seq = state.get("runs_sequence")
                    if runs_seq is not None:
                        idx = min(state["runs_calls"] - 1, len(runs_seq) - 1)
                        runs = runs_seq[idx]
                    else:
                        runs = state["runs"]
                    start = (page - 1) * per_page
                    payload = {"workflow_runs": runs[start : start + per_page]}
                    if not state.get("omit_runs_total_count"):
                        payload["total_count"] = state.get("runs_total_count", len(runs))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps(payload).encode("utf-8"))
                    return

                match = ATTEMPT_JOBS_RE.fullmatch(parsed.path)
                if match:
                    run_id = int(match.group(1))
                    attempt = int(match.group(2))
                    jobs = state["jobs"].get((run_id, attempt), [])
                    start = (page - 1) * per_page
                    payload = {"jobs": jobs[start : start + per_page]}
                    if not state.get("omit_jobs_total_count"):
                        payload["total_count"] = state.get("jobs_total_count", len(jobs))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps(payload).encode("utf-8"))
                    return

                self.send_response(404)
                self.end_headers()

        stub = _StubGitHubApi(Handler)
        self.addCleanup(stub.close)
        return stub

    def test_accepts_green_master_push_ci_run_and_partial_rerun(self):
        state = {
            "runs": [
                _make_run(100, 10, conclusion="failure"),
                _make_run(
                    101,
                    11,
                    run_attempt=2,
                    path=".github/workflows/ci.yml@master",
                    conclusion="success",
                ),
                _make_run(102, 12, event="pull_request", conclusion="failure"),
                _make_run(103, 13, head_branch="other", conclusion="failure"),
                _make_run(
                    104,
                    14,
                    path=".github/workflows/ci.yml.bak",
                    conclusion="failure",
                ),
            ],
            "jobs": {
                (101, 1): [
                    {"name": name, "status": "completed", "conclusion": "failure" if name == "sonar" else "success"}
                    for name in sorted(crc.REQUIRED_CI_JOBS)
                ],
                # Partial rerun ("Re-run failed jobs"): attempt 2 re-executes sonar only.
                (101, 2): [{"name": "sonar", "status": "completed", "conclusion": "success"}],
            },
        }
        stub = self._start_stub(state)
        result = crc.verify_release_ci(
            REPO,
            COMMIT_SHA,
            api_base=stub.base_url,
            allow_custom_api_base=True,
            token="test-tok",
        )
        self.assertEqual(result["run_id"], 101)
        self.assertEqual(result["run_number"], 11)
        self.assertEqual(result["run_attempt"], 2)
        self.assertEqual(set(result["verified_jobs"]), crc.REQUIRED_CI_JOBS)
        self.assertTrue(all(a == "Bearer test-tok" for a in state["auth"]))
        self.assertTrue(all(ua == crc.USER_AGENT for ua in state["ua"]))

        # Un-rerun earlier failed job still fails closed.
        state["jobs"][(101, 1)] = [
            {
                "name": name,
                "status": "completed",
                "conclusion": "failure" if name in ("sonar", "test (windows-2022)") else "success",
            }
            for name in sorted(crc.REQUIRED_CI_JOBS)
        ]
        with self.assertRaisesRegex(ValueError, "test \\(windows-2022\\).*failure"):
            crc.verify_release_ci(
                REPO,
                COMMIT_SHA,
                api_base=stub.base_url,
                allow_custom_api_base=True,
                token="test-tok",
            )

    def test_rejects_missing_in_progress_or_latest_failed_ci_run(self):
        state = {"runs": [], "jobs": {}}
        stub = self._start_stub(state)

        with self.assertRaisesRegex(ValueError, "No push CI workflow run"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        state["runs"] = [_make_run(200, 20, status="in_progress", conclusion=None)]
        with self.assertRaisesRegex(ValueError, "is still 'in_progress'"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        state["runs"] = [
            _make_run(201, 21, conclusion="success"),
            _make_run(202, 22, conclusion="failure"),
        ]
        state["jobs"] = {(201, 1): _green_jobs(), (202, 1): _green_jobs()}
        with self.assertRaisesRegex(ValueError, "concluded with 'failure'"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

    def test_rejects_rerun_starting_between_run_and_job_reads(self):
        state = {
            "runs_sequence": [
                [_make_run(250, 25, run_attempt=1, status="completed", conclusion="success")],
                [_make_run(250, 25, run_attempt=2, status="in_progress", conclusion=None)],
            ],
            "jobs": {(250, 1): _green_jobs()},
        }
        stub = self._start_stub(state)
        with self.assertRaisesRegex(ValueError, "attempt 2.*is still 'in_progress'"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        state2 = {
            "runs_sequence": [
                [_make_run(251, 26, run_attempt=1, status="completed", conclusion="success")],
                [_make_run(251, 26, run_attempt=2, status="completed", conclusion="success")],
            ],
            "jobs": {(251, 1): _green_jobs()},
        }
        stub2 = self._start_stub(state2)
        with self.assertRaisesRegex(ValueError, "CI run changed during verification"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub2.base_url, allow_custom_api_base=True
            )

    def test_rejects_missing_or_unsuccessful_jobs_and_redirects(self):
        jobs = [j for j in _green_jobs() if j["name"] != "sonar"]
        state = {"runs": [_make_run(301, 31)], "jobs": {(301, 1): jobs}}
        stub = self._start_stub(state)

        with self.assertRaisesRegex(ValueError, "missing required job\\(s\\): sonar"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        state["jobs"][(301, 1)] = _green_jobs() + [
            {"name": "extra-check", "status": "completed", "conclusion": "skipped"}
        ]
        with self.assertRaisesRegex(ValueError, "extra-check"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        state["redirect"] = True
        with self.assertRaisesRegex(ValueError, "Unexpected HTTP 302 redirect"):
            crc.verify_release_ci(
                REPO,
                COMMIT_SHA,
                api_base=stub.base_url,
                allow_custom_api_base=True,
                token="secret-tok",
            )

    def test_rejects_invalid_inputs_and_untrusted_api_origin(self):
        with self.assertRaisesRegex(ValueError, "Invalid commit SHA"):
            crc.verify_release_ci(REPO, "9b4eed5")
        with self.assertRaisesRegex(ValueError, "Invalid repository name"):
            crc.verify_release_ci("not-a-repo", COMMIT_SHA)
        with self.assertRaisesRegex(ValueError, "Invalid workflow filename"):
            crc.verify_release_ci(REPO, COMMIT_SHA, workflow_file="../evil.yml")
        with self.assertRaisesRegex(ValueError, "Refusing non-GitHub API origin"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base="https://evil.example", token="secret-tok"
            )
        with self.assertRaisesRegex(ValueError, "Refusing non-GitHub API origin"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base="http://api.github.com", token="secret-tok"
            )

    def test_paginates_workflow_runs(self):
        other_sha = "0" * 40
        runs = [_make_run(i, i, head_sha=other_sha) for i in range(1, 106)]
        runs.append(_make_run(500, 500, head_sha=COMMIT_SHA))
        state = {"runs": runs, "jobs": {(500, 1): _green_jobs()}}
        stub = self._start_stub(state)

        result = crc.verify_release_ci(
            REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
        )
        self.assertEqual(result["run_id"], 500)

    def test_rejects_incomplete_pages_missing_run_metadata_and_empty_attempts(self):
        # Short page where total_count claims more items exist must fail closed.
        state = {
            "runs": [_make_run(601, 61)],
            "runs_total_count": 2,
            "jobs": {(601, 1): _green_jobs()},
        }
        stub = self._start_stub(state)
        with self.assertRaisesRegex(ValueError, "Incomplete GitHub API response"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        # Invalid total_count type (boolean, null, or omitted) must fail closed.
        state["runs_total_count"] = True
        with self.assertRaisesRegex(ValueError, "invalid total_count"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )
        state["runs_total_count"] = None
        with self.assertRaisesRegex(ValueError, "invalid total_count"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )
        del state["runs_total_count"]
        state["omit_runs_total_count"] = True
        with self.assertRaisesRegex(ValueError, "invalid total_count"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )
        del state["omit_runs_total_count"]

        # Contradictory total_count (0 claimed while 4 jobs returned) must fail closed.
        state["jobs_total_count"] = 0
        with self.assertRaisesRegex(ValueError, "Contradictory GitHub API response"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )
        del state["jobs_total_count"]

        # Undercount on a full page (claims 100 while page 2 has item 101) must fail closed.
        other_sha = "0" * 40
        undercount_runs = [_make_run(i, i, head_sha=other_sha) for i in range(1, 100)]
        undercount_runs.append(_make_run(601, 61, head_sha=COMMIT_SHA, conclusion="success"))
        undercount_runs.append(_make_run(699, 699, head_sha=COMMIT_SHA, conclusion="failure"))
        state["runs"] = undercount_runs
        state["runs_total_count"] = 100
        with self.assertRaisesRegex(ValueError, "Contradictory GitHub API response"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )
        del state["runs_total_count"]

        # Malformed newer failed run (missing, whitespace-only, or bad SHA) must fail closed.
        for missing_field in ("path", "head_sha", "head_branch", "event"):
            malformed = _make_run(605, 65, conclusion="failure")
            del malformed[missing_field]
            state["runs"] = [_make_run(601, 61, conclusion="success"), malformed]
            with self.subTest(missing_field=missing_field), self.assertRaisesRegex(
                ValueError, f"Invalid CI run field '{missing_field}'"
            ):
                crc.verify_release_ci(
                    REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
                )

            blank = _make_run(606, 66, conclusion="failure")
            blank[missing_field] = "   "
            state["runs"] = [_make_run(601, 61, conclusion="success"), blank]
            with self.subTest(blank_field=missing_field), self.assertRaisesRegex(
                ValueError, f"Invalid CI run field '{missing_field}'"
            ):
                crc.verify_release_ci(
                    REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
                )

        bad_sha_run = _make_run(607, 67, head_sha="bad-sha", conclusion="failure")
        state["runs"] = [_make_run(601, 61, conclusion="success"), bad_sha_run]
        with self.assertRaisesRegex(ValueError, "Invalid CI run field 'head_sha'"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        # Newer failed run missing run_number must not default to 0 and lose to an older green run.
        malformed_failed = _make_run(602, 62, conclusion="failure")
        del malformed_failed["run_number"]
        state["runs"] = [_make_run(601, 61, conclusion="success"), malformed_failed]
        with self.assertRaisesRegex(ValueError, "Invalid CI run field 'run_number'"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        # Missing run_attempt on a matching run must fail closed instead of defaulting to 1.
        malformed_attempt = _make_run(603, 63, conclusion="success")
        del malformed_attempt["run_attempt"]
        state["runs"] = [malformed_attempt]
        with self.assertRaisesRegex(ValueError, "Invalid CI run field 'run_attempt'"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

        # Empty jobs list on a later attempt must fail closed even when attempt 1 was green.
        state["runs"] = [_make_run(604, 64, run_attempt=2, conclusion="success")]
        state["jobs"] = {(604, 1): _green_jobs(), (604, 2): []}
        with self.assertRaisesRegex(ValueError, "attempt 2: reported no jobs"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )

    def test_supports_github_50_reruns_and_enforces_attempt_cap(self):
        # GitHub Actions allows up to 50 reruns (attempt 51); MAX_ATTEMPTS must allow it.
        jobs = {(700, 1): _green_jobs()}
        for attempt in range(2, 52):
            jobs[(700, attempt)] = [{"name": "sonar", "status": "completed", "conclusion": "success"}]
        state = {"runs": [_make_run(700, 70, run_attempt=51)], "jobs": jobs}
        stub = self._start_stub(state)

        result = crc.verify_release_ci(
            REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
        )
        self.assertEqual(result["run_attempt"], 51)

        state["runs"] = [_make_run(701, 71, run_attempt=crc.MAX_ATTEMPTS + 1)]
        with self.assertRaisesRegex(ValueError, "exceeds limit"):
            crc.verify_release_ci(
                REPO, COMMIT_SHA, api_base=stub.base_url, allow_custom_api_base=True
            )


if __name__ == "__main__":
    unittest.main()
