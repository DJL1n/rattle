# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Release inputs to the outside-project comparison. No project is fetched or run."""
import hashlib
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

import comparison

REPO = "test/repo"
WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
OLD, NEW = "a" * 40, "b" * 40


def run(number, sha, **changes):
    return dict({"id": number, "head_sha": sha, "head_branch": "main", "head_repository": {"full_name": REPO},
                 "event": "workflow_dispatch", "run_attempt": 1, "conclusion": "success",
                 "path": ".github/workflows/bootstrap.yml", "created_at": f"2026-12-{number:02}T09:00:00Z"}, **changes)


class Selection(unittest.TestCase):
    def setUp(self):
        self.new = run(12, NEW, head_branch="v1")
        self.old = run(5, OLD, event="schedule")
        self.scheduled = [self.old]
        self.manual = []
        self.files = {5: [{"name": "rattle-" + OLD, "expired": False}]}

    def api(self, path):
        self.assertTrue(path.startswith("repos/test/repo/actions/"))
        if path.endswith("/runs/12"):
            return self.new
        if "/artifacts?" in path:
            return {"artifacts": self.files[int(path.split("/runs/")[1].split("/")[0])]}
        self.assertIn("/workflows/bootstrap.yml/runs?branch=main&event=", path)
        self.assertIn("&status=success&per_page=100&page=", path)
        page = int(path.split("page=")[-1])
        runs = self.scheduled if "event=schedule" in path else self.manual
        return {"workflow_runs": runs[(page - 1) * 100:page * 100]}

    def choose(self):
        return comparison.pair(REPO, "12", NEW, self.api)

    def test_the_tag_build_is_paired_with_the_latest_live_earlier_source_build(self):
        self.manual = [run(1, OLD), run(14, OLD), run(10, NEW), run(8, OLD), run(7, OLD)]
        self.files[8] = [{"name": "compiler", "expired": False}]
        self.files[7] = [{"name": "rattle-" + OLD, "expired": True}]
        self.assertEqual(self.choose(), {"new": {"run": 12, "commit": NEW}, "last": {"run": 5, "commit": OLD}})

    def test_an_earlier_manual_run_can_win_on_the_next_page(self):
        self.manual = [run(11, NEW)] * 100 + [run(6, OLD)]
        self.files[6] = self.files[5]
        self.assertEqual(self.choose()["last"]["run"], 6)

    def test_no_other_run_can_take_the_place_of_the_one_in_the_package(self):
        for change in ({"head_sha": OLD}, {"id": 11}, {"event": "push"}, {"event": "pull_request"},
                       {"conclusion": "failure"}, {"run_attempt": 2}, {"path": "other.yml"},
                       {"head_repository": None}, {"head_repository": {"full_name": "another/repo"}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "first bootstrap"):
                self.new = run(12, NEW, **change)
                self.choose()
        with self.assertRaisesRegex(ValueError, "must name"):
            comparison.pair(REPO, "", NEW, self.api)

    def test_no_baseline_holds_the_release(self):
        self.manual = [run(2, OLD, head_branch="topic"), run(13, OLD), run(6, NEW), run(4, OLD, run_attempt=2)]
        self.files[5] *= 2
        with self.assertRaisesRegex(ValueError, "no earlier source build"):
            self.choose()


class Release(unittest.TestCase):
    def test_sign_waits_for_both_workflows_before_the_release_environment(self):
        release = (WORKFLOWS / "release.yml").read_text()
        self.assertIn("source_run: ${{ steps.source.outputs.run }}", release)
        self.assertIn("compiler_sha256: ${{ steps.inputs.outputs.compiler_sha256 }}", release)
        mac, rest = release.split("\n  macos:\n")[1].split("\n  outside:\n")
        outside, sign = rest.split("\n  sign:\n")
        for name, job in (("macos-build", mac), ("outside-projects", outside)):
            self.assertIn(f"uses: ./.github/workflows/{name}.yml", job)
            self.assertIn("needs: package", job)
            for word in ("secrets", "environment:", "write"):
                self.assertNotIn(word, job)
        self.assertIn("for_release: true", outside)
        self.assertIn("new: ${{ needs.package.outputs.source_run }}", outside)
        self.assertIn("compiler_sha256: ${{ needs.package.outputs.compiler_sha256 }}", outside)
        self.assertIn("needs: [package, trial, macos, outside]", sign)
        self.assertIn("environment: release", sign)

    def test_a_different_compiler_stops_the_comparison_before_upload(self):
        workflow = (WORKFLOWS / "outside-projects.yml").read_text()
        step = workflow.split("      - name: Pick them and fetch them\n")[1].split("\n      - uses:", 1)[0]
        self.assertIn("FOR_RELEASE: ${{ inputs.for_release }}", step)
        self.assertIn("COMPILER_SHA256: ${{ inputs.compiler_sha256 }}", step)
        self.assertIn("NEW: ${{ inputs.new }}", step)
        self.assertIn('if [ "$FOR_RELEASE" = true ]; then\n            python3 -B tools/install/comparison.py', step)
        # Exercise just the comparison after the two downloads, with plain text for the compiler.
        shell = step.split("sha256sum compilers/last/rattle compilers/new/rattle\n")[1].split('echo "names=', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "compilers/new/rattle"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"packaged compiler")
            expected = hashlib.sha256(binary.read_bytes()).hexdigest()
            helpers = '' if Path("/usr/bin/sha256sum").exists() else 'sha256sum() { shasum -a 256 "$@"; }\n'
            for value in (expected, "", "0" * 64):
                env = dict(PATH="/usr/bin:/bin", FOR_RELEASE="true", COMPILER_SHA256=value)
                done = subprocess.run(["bash", "-e", "-c", helpers + textwrap.dedent(shell)],
                                      cwd=tmp, env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(done.returncode, 0 if value == expected else 1, done.stdout + done.stderr)
                if value != expected:
                    self.assertIn("differs from the one used for the package", done.stdout)


if __name__ == "__main__":
    unittest.main()
