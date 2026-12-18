import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "draft_github_release.sh"
# Keeps the uploaded files in a folder and answers the two API queries of the script.
GH = """#!/usr/bin/env bash
set -euo pipefail
case "$1 $2" in
  "api --paginate")
    if [[ "$*" == *assets* ]]; then
      if [[ -n "${LATE:-}" && ! -e "$STORE.asked" ]]; then touch "$STORE.asked"; exit 0; fi
      for file in "$STORE"/*; do echo "sha256:$(shasum -a 256 "$file" | cut -d' ' -f1)  $(basename "$file")"; done
    else
      cat "$STORE.tags"
    fi ;;
  "release create")
    printf '%s\\n' "$@" > "$STORE.arguments"
    mkdir "$STORE"
    for argument; do if [[ "$argument" == ./* ]]; then cp "$argument" "$STORE/"; fi; done
    if [[ -n "${DAMAGE:-}" ]]; then echo damaged >> "$STORE/checksums.txt"; fi ;;
  *) exit 9 ;;
esac
"""


@unittest.skipIf(os.name == "nt", "the script runs on Linux")
class DraftGitHubReleaseTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bundle = self.root / "bundle"
        self.store = self.root / "store"
        (self.root / "bin").mkdir()
        self.bundle.mkdir()
        gh = self.root / "bin/gh"
        gh.write_text(GH)
        gh.chmod(0o755)
        sleep = self.root / "bin/sleep"
        sleep.write_text("#!/bin/sh\n")
        sleep.chmod(0o755)
        (self.root / "store.tags").write_text("v0.1.1\nv1.2.0-rc.1\n")
        self.names = ["pyloros-1.2.0.jar", "pyloros-1.2.0.jar.asc", "pyloros-1.2.0.pom"]
        checksums = ""
        for name in self.names:
            (self.bundle / name).write_text(name)
            checksums += f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n"
        (self.bundle / "checksums.txt").write_text(checksums)
        self.digest = hashlib.sha256(checksums.encode()).hexdigest()

    def run_script(self, **extra) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(SCRIPT), str(self.bundle)],
            env={**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "STORE": str(self.store),
                 "CHECKSUMS_SHA256": self.digest, "VERSION": "1.2.0", "COMMIT": "c" * 40,
                 "GITHUB_REPOSITORY": "owner/repo", **extra},
            capture_output=True, text=True, check=False)

    def refuse(self) -> None:
        self.assertNotEqual(self.run_script().returncode, 0)
        self.assertFalse(self.store.exists())

    def test_draft_has_all_files(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({path.name for path in self.store.iterdir()}, {*self.names, "checksums.txt"})
        arguments = (self.root / "store.arguments").read_text().splitlines()
        self.assertIn("--draft", arguments)
        self.assertEqual(arguments[arguments.index("--target") + 1], "c" * 40)
        self.assertEqual(arguments[2], "v1.2.0")

    def test_changed_missing_and_extra_files_are_refused(self):
        extra = self.bundle / "extra.jar"
        extra.write_text("extra")
        self.refuse()
        extra.unlink()
        jar = self.bundle / self.names[0]
        jar.write_text("changed")
        self.refuse()
        jar.unlink()
        self.refuse()

    def test_changed_checksums_are_refused(self):
        with (self.bundle / "checksums.txt").open("a") as file:
            file.write("\n")
        self.refuse()

    def test_existing_release_is_refused(self):
        (self.root / "store.tags").write_text("v1.2.0\n")
        self.refuse()

    def test_draft_that_is_listed_late_is_accepted(self):
        result = self.run_script(LATE="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.root / "store.asked").exists())

    def test_damaged_upload_is_reported(self):
        result = self.run_script(DAMAGE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Do not publish the draft", result.stderr)


if __name__ == "__main__":
    unittest.main()
