# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Run the compiler download step with local API replies and a zip of plain text."""
import hashlib
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
SHA = "a" * 40
SOURCE = "stages 2 to 5"
LAST = "with the last compiler"
# Apply the step's real filters. Simulate an API error after an apparently good page.
GH = r"""#!/bin/bash
set -eu
echo "$*" >> calls
case "$*" in
  "api repos/test/repo/actions/artifacts/91/zip") exec cat compiler.zip ;;
esac
[[ $1 == api && $2 == --paginate && $4 == --jq ]]
case "$3" in
  *"/workflows/bootstrap.yml/runs?"*"&event=workflow_dispatch&"*) page=manual ;;
  *"/workflows/bootstrap.yml/runs?"*"&event=schedule&"*) page=scheduled ;;
  */runs/*/attempts/1/jobs\?*) page=${3#*/runs/}; page=${page%%/*} ;;
  */runs/41/artifacts\?*) page=assets ;;
  *) exit 2 ;;
esac
jq -r "$5" "$page.json"
[[ $page != "$FAIL_AFTER" ]]
"""


def job(name, *steps, conclusion="success"):
    return {"name": name, "conclusion": conclusion,
            "steps": [{"name": step, "conclusion": "success"} for step in steps]}


class Compiler(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.binary = self.root / "rattle/build/rattle"
        self.temp = self.root / "temp"
        self.temp.mkdir()
        gh = self.root / "gh"
        gh.write_text(GH)
        gh.chmod(0o755)
        with zipfile.ZipFile(self.root / "compiler.zip", "w") as archive:
            archive.writestr("rattle", "from source")
        digest = hashlib.sha256((self.root / "compiler.zip").read_bytes()).hexdigest()
        self.record = f"Compiler artifact 91 {digest}"
        self.page("assets", artifacts=[{"name": "rattle-" + SHA, "id": 91, "expired": False}])
        self.page("41", jobs=[job(LAST, conclusion="skipped"), job(SOURCE, self.record)])

    def page(self, name, **fields):
        (self.root / (name + ".json")).write_text(json.dumps(fields))

    def take(self, *, manual=(42, 41), scheduled=(), fail_after=""):
        for name, event, ids in [("manual", "workflow_dispatch", manual), ("scheduled", "schedule", scheduled)]:
            self.page(name, workflow_runs=[dict(id=i, head_sha=SHA, event=event, conclusion="success",
                                                run_attempt=1) for i in ids])
        text = WORKFLOW.read_text().split("      - name: Take the compiler that bootstrap.yml", 1)[1]
        shell = text.split("        run: |\n", 1)[1].split("\n      - ", 1)[0]
        env = dict(os.environ, PATH=f"{self.root}:/usr/bin:/bin:/sbin", TAG="v1", GITHUB_SHA=SHA,
                   GH_REPO="test/repo", RUNNER_TEMP=str(self.temp), FAIL_AFTER=fail_after,
                   GITHUB_STEP_SUMMARY=str(self.root / "summary"), GITHUB_SERVER_URL="https://example.org")
        return subprocess.run(["bash", "-e", "-c", textwrap.dedent(shell)], cwd=self.root, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15)

    def refuses(self, message, **options):
        run = self.take(**options)
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertIn(message, run.stdout)
        self.assertFalse(self.binary.exists())
        self.assertNotIn("/artifacts/91/zip", (self.root / "calls").read_text())

    def test_newer_cached_build_does_not_hide_a_manual_source_build(self):
        self.page("42", jobs=[job(LAST), job(SOURCE, conclusion="skipped")])
        run = self.take()
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertEqual(self.binary.read_bytes(), b"from source")

    def test_newer_cached_build_does_not_hide_a_scheduled_source_build(self):
        self.page("42", jobs=[job(LAST)])
        run = self.take(manual=(42,), scheduled=(41,))
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertEqual(self.binary.read_bytes(), b"from source")

    def test_only_a_cached_build(self):
        self.page("42", jobs=[job(LAST)])
        self.refuses("from=source", manual=(42,))

    def test_no_fallback_for_a_missing_build_record(self):
        self.page("42", jobs=[job(SOURCE)])
        self.refuses("Expected one compiler artifact ID")

    def test_no_fallback_for_an_ambiguous_build(self):
        self.page("42", jobs=[job(LAST), job(SOURCE, self.record)])
        self.refuses("Expected one compiler artifact ID")

    def test_no_fallback_after_a_partial_job_list(self):
        self.page("42", jobs=[job(LAST)])
        self.refuses("Could not read the jobs", fail_after="42")


if __name__ == "__main__":
    unittest.main()
