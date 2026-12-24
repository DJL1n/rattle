# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Release inputs to the outside-project comparison. No project is fetched or run."""
import base64
import hashlib
import json
import shutil
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

import comparison

REPO = "test/repo"
WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
OLD, NEW = "a" * 40, "b" * 40
DIGEST = "c" * 64


def source(*steps):
    return {"name": "stages 2 to 5", "conclusion": "success",
            "steps": [{"name": s, "conclusion": "success"} for s in steps]}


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
        self.files = {5: [{"id": 91, "name": "rattle-" + OLD, "expired": False, "digest": "sha256:" + DIGEST}]}
        self.jobs = [source("Compiler artifact 91 " + DIGEST)]
        self.workflow = b"- name: Compiler artifact ..."

    def test_a_cached_run_with_a_matching_name_is_not_a_source_build(self):
        for name in ("with the last compiler", "with the last compiler / compiler"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "no earlier source build"):
                self.jobs = [dict(source(), name=name)]
                self.choose()

    def test_the_build_record_must_match_the_listed_upload(self):
        for record in ((), ("Compiler artifact 92 " + DIGEST,), ("Compiler artifact 91 " + "d" * 64,),
                       ("Compiler artifact 91 malformed",), ("Compiler artifact 91 " + DIGEST,) * 2):
            with self.subTest(record=record), self.assertRaisesRegex(ValueError, "build record"):
                self.jobs = [source(*record)]
                self.choose()

    def test_only_a_workflow_predating_build_records_can_use_the_upload_digest_alone(self):
        self.workflow = b"- name: Stages 2 to 5"
        self.jobs = [source("Stages 2 to 5", "Run actions/upload-artifact@v7")]
        self.jobs[0]["steps"][1].update(started_at="09:01:30", completed_at="09:01:42")
        self.files[5][0]["created_at"] = "09:01:38"
        self.assertEqual(self.choose()["last"]["sha256"], DIGEST)
        self.files[5][0]["created_at"] = "09:05:00"
        with self.assertRaisesRegex(ValueError, "build record"):
            self.choose()
        self.files[5][0]["digest"] = None
        with self.assertRaisesRegex(ValueError, "digest"):
            self.choose()

    def test_conflicting_source_jobs_on_a_second_page_stop_selection(self):
        self.jobs.extend([dict(source(), name="tests")] * 99 + [source("Compiler artifact 91 " + DIGEST)])
        with self.assertRaisesRegex(ValueError, "source job"):
            self.choose()

    def api(self, path):
        self.assertTrue(path.startswith("repos/test/repo/"))
        if path == f"repos/{REPO}/contents/.github/workflows/bootstrap.yml?ref={OLD}":
            return {"content": base64.b64encode(self.workflow).decode()}
        if "/attempts/1/jobs?" in path:
            page = int(path.split("page=")[-1])
            return {"jobs": self.jobs[(page - 1) * 100:page * 100]}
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
        self.assertEqual(self.choose(), {"new": {"run": 12, "commit": NEW, "artifact": "rattle-" + NEW},
                                         "last": {"run": 5, "commit": OLD, "artifact": 91, "sha256": DIGEST}})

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

    def test_two_uploads_of_the_earlier_compiler_hold_the_release(self):
        self.files[5] *= 2
        with self.assertRaisesRegex(ValueError, "more than one"):
            self.choose()

    def test_no_baseline_holds_the_release(self):
        self.manual = [run(2, OLD, head_branch="topic"), run(13, OLD), run(6, NEW), run(4, OLD, run_attempt=2)]
        self.files[5] = []
        with self.assertRaisesRegex(ValueError, "no earlier source build"):
            self.choose()


class Release(unittest.TestCase):
    def test_the_earlier_zip_is_checked_before_unpacking(self):
        with tempfile.TemporaryDirectory() as d:
            archive, binary = Path(d) / "compiler.zip", Path(d) / "last/rattle"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("rattle", "old compiler")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                comparison.unpack(archive, DIGEST, binary)
            self.assertFalse(binary.exists())
            comparison.unpack(archive, digest, binary)
            self.assertEqual(binary.read_bytes(), b"old compiler")
            with zipfile.ZipFile(archive, "a") as z:
                z.writestr("extra", "another file")
            with self.assertRaisesRegex(ValueError, "just rattle"):
                comparison.unpack(archive, hashlib.sha256(archive.read_bytes()).hexdigest(), binary)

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
        shell = step.split("        run: |\n")[1].split('echo "names=', 1)[0]
        helpers = '' if Path("/usr/bin/sha256sum").exists() else 'sha256sum() { shasum -a 256 "$@"; }\n'
        for value in (hashlib.sha256(b"packaged compiler").hexdigest(), "", "0" * 64):
            with self.subTest(digest=value), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "tools/install").mkdir(parents=True)
                shutil.copyfile(comparison.__file__, root / "tools/install/comparison.py")
                with zipfile.ZipFile(root / "old.zip", "w") as archive:
                    archive.writestr("rattle", "earlier compiler")
                digest = hashlib.sha256((root / "old.zip").read_bytes()).hexdigest()
                asset = {"id": 91, "name": "rattle-" + OLD, "expired": False, "digest": "sha256:" + digest}
                for name, reply in (("new", run(12, NEW, head_branch="v1")),
                                    ("sources", {"workflow_runs": [run(5, OLD)]}),
                                    ("uploads", {"artifacts": [asset]}),
                                    ("jobs", {"jobs": [source("Compiler artifact 91 " + digest)]})):
                    (root / name).write_text(json.dumps(reply))
                gh = root / "gh"
                gh.write_text(r"""#!/bin/bash
set -eu
case "$*" in
  "api repos/test/repo/actions/runs/12") cat new ;;
  *"branch=main&event=workflow_dispatch&"*) cat sources ;;
  *"branch=main&event=schedule&"*) echo '{"workflow_runs":[]}' ;;
  *"/runs/5/attempts/1/jobs?"*) cat jobs ;;
  *"/runs/5/artifacts?"*) cat uploads ;;
  "api repos/test/repo/actions/artifacts/91/zip") cat old.zip ;;
  "run download 12 --name rattle-$GITHUB_SHA --dir compilers/new")
    mkdir compilers/new
    printf 'packaged compiler' > compilers/new/rattle ;;
  *) echo "unexpected request: $*" >&2; exit 2 ;;
esac
""")
                gh.chmod(0o755)
                env = dict(PATH=f"{tmp}:/usr/bin:/bin", FOR_RELEASE="true", COMPILER_SHA256=value,
                           GH_REPO=REPO, GITHUB_SHA=NEW, NEW="12", GITHUB_OUTPUT=str(root / "outputs"))
                done = subprocess.run(["bash", "-e", "-c", helpers + textwrap.dedent(shell)],
                                      cwd=tmp, env=env, capture_output=True, text=True, timeout=15)
                if not value or value == "0" * 64:
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertIn("differs from the one used for the package", done.stdout)
                else:
                    self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                    self.assertEqual((root / "compilers/last/rattle").read_bytes(), b"earlier compiler")
                    self.assertEqual((root / "outputs").read_text(), f"last={OLD}\nnew={NEW}\n")


if __name__ == "__main__":
    unittest.main()
