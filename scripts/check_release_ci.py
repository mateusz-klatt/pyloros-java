#!/usr/bin/env python3
"""Verify that CI completed successfully on the exact release commit."""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_BRANCH = "master"
DEFAULT_WORKFLOW_FILE = "ci.yml"
DEFAULT_WORKFLOW_PATH = ".github/workflows/ci.yml"
REQUIRED_CI_JOBS = frozenset(
    {
        "test (ubuntu-24.04)",
        "test (macos-15)",
        "test (windows-2022)",
        "sonar",
    }
)
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
WORKFLOW_FILE_RE = re.compile(r"^[A-Za-z0-9_.-]+\.ya?ml$")
HTTP_TIMEOUT_SECONDS = 30
PER_PAGE = 100
MAX_PAGES = 20
MAX_ATTEMPTS = 60
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
USER_AGENT = "pyloros-java-release-ci-gate"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"Unexpected HTTP {code} redirect from {req.full_url}")


def _validate_api_base(api_base: str, *, allow_custom_api_base: bool = False) -> str:
    parsed = urllib.parse.urlsplit(api_base)
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError(f"Invalid GitHub API base URL: {api_base!r}")
    if not allow_custom_api_base:
        if (
            parsed.scheme != "https"
            or parsed.netloc != "api.github.com"
            or parsed.path not in ("", "/")
        ):
            raise ValueError(
                f"Refusing non-GitHub API origin (expected {DEFAULT_API_BASE}): {api_base!r}"
            )
        return DEFAULT_API_BASE
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid API base URL: {api_base!r}")
    return api_base.rstrip("/")


def _matches_workflow_path(actual_path: object, expected_path: str) -> bool:
    if not isinstance(actual_path, str):
        return False
    return actual_path == expected_path or actual_path.startswith(f"{expected_path}@")


def _github_get_json(url: str, token: str, *, timeout: int = HTTP_TIMEOUT_SECONDS) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            body = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as err:
        with err:
            detail = err.read(4096).decode("utf-8", errors="replace").strip()[:300]
        raise ValueError(f"GitHub API returned HTTP {err.code} for {url}: {detail}") from err

    if len(body) > MAX_RESPONSE_BYTES:
        raise ValueError(f"GitHub API response exceeded {MAX_RESPONSE_BYTES} bytes for {url}")
    if status != 200:
        raise ValueError(f"GitHub API returned unexpected HTTP {status} for {url}")
    payload = json.loads(body.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"Expected JSON object from GitHub API for {url}")
    return payload


def _require_positive_int(obj: dict, key: str, context: str) -> int:
    value = obj.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"Invalid {context} field {key!r}: {value!r}")
    return value


def _require_non_empty_str(obj: dict, key: str, context: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Invalid {context} field {key!r}: {value!r}")
    return value


def _paginate(
    api_base: str,
    path: str,
    list_key: str,
    token: str,
    query: dict[str, str] | None = None,
) -> list[dict]:
    items: list[dict] = []
    expected_total: int | None = None
    base = api_base.rstrip("/")
    for page in range(1, MAX_PAGES + 1):
        params = dict(query or {})
        params["per_page"] = str(PER_PAGE)
        params["page"] = str(page)
        url = f"{base}{path}?{urllib.parse.urlencode(params)}"
        payload = _github_get_json(url, token)
        batch = payload.get(list_key)
        if not isinstance(batch, list):
            raise ValueError(f"GitHub API payload missing list field {list_key!r}")
        total = payload.get("total_count")
        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            raise ValueError(f"GitHub API payload has invalid total_count for {path}: {total!r}")
        if expected_total is None:
            expected_total = total
        elif total != expected_total:
            raise ValueError(
                f"Inconsistent GitHub API total_count for {path}: "
                f"page 1 reported {expected_total}, page {page} reported {total}"
            )
        items.extend(batch)
        if len(items) > total:
            raise ValueError(
                f"Contradictory GitHub API response for {path}: "
                f"total_count={total}, received {len(items)} items"
            )
        if len(batch) < PER_PAGE:
            if len(items) != total:
                raise ValueError(
                    f"Incomplete GitHub API response for {path}: "
                    f"expected {total} items, received {len(items)}"
                )
            return items
    raise ValueError(f"GitHub API pagination exceeded {MAX_PAGES} pages for {path}")


def _validate_inputs(repo: str, commit_sha: str, branch: str, workflow_file: str) -> None:
    if not REPO_RE.fullmatch(repo):
        raise ValueError(f"Invalid repository name: {repo!r}")
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        raise ValueError(
            f"Invalid commit SHA (expected 40- or 64-char lowercase hex): {commit_sha!r}"
        )
    if not branch or any(ch.isspace() for ch in branch):
        raise ValueError(f"Invalid branch name: {branch!r}")
    if not WORKFLOW_FILE_RE.fullmatch(workflow_file):
        raise ValueError(f"Invalid workflow filename: {workflow_file!r}")


def _verify_attempt_jobs(
    attempt_jobs_list: list[tuple[int, list[dict]]],
    required_jobs: frozenset[str],
    run_id: int,
) -> list[str]:
    latest: dict[str, tuple[str, str]] = {}
    problems: list[str] = []
    for attempt, jobs in attempt_jobs_list:
        if not jobs:
            problems.append(f"attempt {attempt}: reported no jobs")
            continue
        seen_in_attempt: set[str] = set()
        for job in jobs:
            name = str(job.get("name", ""))
            status = str(job.get("status", ""))
            conclusion = str(job.get("conclusion", ""))
            if not name:
                problems.append(f"attempt {attempt}: unnamed job entry")
                continue
            if name in seen_in_attempt:
                problems.append(f"attempt {attempt}: duplicate job {name!r}")
                continue
            seen_in_attempt.add(name)
            latest[name] = (status, conclusion)

    for name, (status, conclusion) in sorted(latest.items()):
        if status != "completed" or conclusion != "success":
            problems.append(f"{name!r} ({status}/{conclusion})")

    missing = sorted(required_jobs - set(latest))
    if missing:
        problems.append(f"missing required job(s): {', '.join(missing)}")
    if problems:
        raise ValueError(
            f"CI run {run_id} did not pass all required jobs: {'; '.join(problems)}"
        )
    return sorted(latest)


def _fetch_latest_green_run(
    api_base: str,
    repo: str,
    commit_sha: str,
    branch: str,
    workflow_file: str,
    workflow_path: str,
    token: str,
) -> tuple[int, int, int, str]:
    runs = _paginate(
        api_base,
        f"/repos/{repo}/actions/workflows/{urllib.parse.quote(workflow_file, safe='')}/runs",
        "workflow_runs",
        token,
        query={"head_sha": commit_sha, "branch": branch, "event": "push"},
    )
    validated_runs: list[tuple[tuple[int, int, int], dict]] = []
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("Invalid CI run entry in GitHub API response")
        run_id = _require_positive_int(run, "id", "CI run")
        run_number = _require_positive_int(run, "run_number", "CI run")
        run_attempt = _require_positive_int(run, "run_attempt", "CI run")
        head_sha = _require_non_empty_str(run, "head_sha", "CI run")
        if not COMMIT_SHA_RE.fullmatch(head_sha):
            raise ValueError(f"Invalid CI run field 'head_sha': {head_sha!r}")
        head_branch = _require_non_empty_str(run, "head_branch", "CI run")
        event = _require_non_empty_str(run, "event", "CI run")
        path = _require_non_empty_str(run, "path", "CI run")
        if (
            head_sha == commit_sha
            and head_branch == branch
            and event == "push"
            and _matches_workflow_path(path, workflow_path)
        ):
            validated_runs.append(((run_number, run_id, run_attempt), run))

    if not validated_runs:
        raise ValueError(
            f"No push CI workflow run ({workflow_path}) found on {branch} for commit {commit_sha}. "
            "Wait for CI on master to complete before dispatching a release."
        )

    (run_number, run_id, run_attempt), latest = max(validated_runs, key=lambda item: item[0])

    status = str(latest.get("status", ""))
    conclusion = str(latest.get("conclusion", ""))
    if status != "completed":
        raise ValueError(
            f"Latest CI run {run_id} (#{run_number}, attempt {run_attempt}) for commit {commit_sha} "
            f"is still {status!r}. Wait for CI to finish before releasing."
        )
    if conclusion != "success":
        raise ValueError(
            f"Latest CI run {run_id} (#{run_number}, attempt {run_attempt}) for commit {commit_sha} "
            f"concluded with {conclusion!r}."
        )
    return run_id, run_number, run_attempt, str(latest.get("html_url", ""))


def verify_release_ci(
    repo: str,
    commit_sha: str,
    *,
    branch: str = DEFAULT_BRANCH,
    workflow_file: str = DEFAULT_WORKFLOW_FILE,
    workflow_path: str = DEFAULT_WORKFLOW_PATH,
    required_jobs: frozenset[str] = REQUIRED_CI_JOBS,
    api_base: str = DEFAULT_API_BASE,
    allow_custom_api_base: bool = False,
    token: str = "",
) -> dict[str, object]:
    _validate_inputs(repo, commit_sha, branch, workflow_file)
    validated_base = _validate_api_base(api_base, allow_custom_api_base=allow_custom_api_base)

    run_id, run_number, run_attempt, html_url = _fetch_latest_green_run(
        validated_base, repo, commit_sha, branch, workflow_file, workflow_path, token
    )
    if run_attempt > MAX_ATTEMPTS:
        raise ValueError(
            f"CI run {run_id} has {run_attempt} attempts (exceeds limit {MAX_ATTEMPTS})"
        )

    attempt_jobs_list: list[tuple[int, list[dict]]] = []
    for attempt in range(1, run_attempt + 1):
        jobs = _paginate(
            validated_base,
            f"/repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs",
            "jobs",
            token,
        )
        attempt_jobs_list.append((attempt, jobs))
    verified_jobs = _verify_attempt_jobs(attempt_jobs_list, required_jobs, run_id)

    recheck_id, _, recheck_attempt, _ = _fetch_latest_green_run(
        validated_base, repo, commit_sha, branch, workflow_file, workflow_path, token
    )
    if recheck_id != run_id or recheck_attempt != run_attempt:
        raise ValueError(
            f"CI run changed during verification (checked run {run_id} attempt {run_attempt}, "
            f"latest is now run {recheck_id} attempt {recheck_attempt})."
        )

    return {
        "run_id": run_id,
        "run_number": run_number,
        "run_attempt": run_attempt,
        "html_url": html_url,
        "verified_jobs": verified_jobs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="owner/name repository")
    parser.add_argument("--commit", required=True, help="Full release commit SHA (40 or 64 hex chars)")
    parser.add_argument("--branch", default=DEFAULT_BRANCH)
    parser.add_argument("--workflow-file", default=DEFAULT_WORKFLOW_FILE)
    parser.add_argument("--workflow-path", default=DEFAULT_WORKFLOW_PATH)
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN", "")
    try:
        result = verify_release_ci(
            args.repo,
            args.commit,
            branch=args.branch,
            workflow_file=args.workflow_file,
            workflow_path=args.workflow_path,
            api_base=DEFAULT_API_BASE,
            token=token,
        )
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as err:
        sys.exit(f"release CI check: {err}")

    print(
        f"Verified green CI run {result['run_id']} (#{result['run_number']}, "
        f"attempt {result['run_attempt']}) for {args.commit}: "
        f"{', '.join(result['verified_jobs'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
