"""rattle_compiler.py is the one way a runner gets a Rattle compiler, and .github/rattle-compiler.json the one place that names it."""
import contextlib
import copy
import datetime
import hashlib
import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path

import rattle_compiler as R

ROOT = Path(__file__).resolve().parents[2]
SUM = hashlib.sha256
COMMIT = "c" * 40
DAY = datetime.date(2026, 12, 24)


def packed(data=b"compiler"):
    """A zip as GitHub gives an artifact: the one file `rattle`."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as it:
        it.writestr("rattle", data)
    return out.getvalue()


def a_file(zipped=None):
    zipped = packed() if zipped is None else zipped
    return {
        "repository": "o/r", "workflow": ".github/workflows/bootstrap.yml",
        "pin": {"commit": COMMIT, "expires": "2027-03-01"},
        "compilers": [{"name": "linux", "system": "Linux", "machine": "x86_64", "artifact": "rattle-{commit}", "sha256": SUM(zipped).hexdigest()}],
        "merges_wait_for": ["ubuntu-latest"],
        "targets": [{"name": "linux", "runner": "ubuntu-latest", "compiler": "linux", "state": "required"},
                    {"name": "mac", "runner": "macos-latest", "state": "waiting", "waits_for": "its compiler"}],
        "other_ways": {},
    }


def an_artifact(**change):
    it = {"id": 7, "name": f"rattle-{COMMIT}", "expired": False,
          "workflow_run": {"head_branch": "main", "head_repository_id": 1, "repository_id": 1}}
    run = {key: change.pop(key) for key in list(change) if key in it["workflow_run"]}
    return {**it, **change, "workflow_run": {**it["workflow_run"], **run}}


class Fetch(unittest.TestCase):
    def fetch(self, data=None, artifacts=None, zipped=None, system="Linux", machine="x86_64", today=DAY):
        zipped = packed() if zipped is None else zipped
        self.asked, self.ran = [], []

        def ask(*args, out=None):
            self.asked.append(args)
            if out is None:
                return json.dumps({"artifacts": [an_artifact()] if artifacts is None else artifacts})
            Path(out).write_bytes(zipped)
            return None

        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as said:
            package = R.fetch(a_file() if data is None else data, Path(folder) / "new", system, machine, today,
                              ask=ask, run=lambda command, check: self.ran.append(command))
            self.said = said.getvalue()
            return package, (Path(folder) / "new/download/rattle").read_bytes()

    def test_it_gives_the_pinned_compiler_and_the_library_of_the_same_commit(self):
        package, compiler = self.fetch()
        self.assertEqual(compiler, b"compiler")
        self.assertEqual(package.name, "package")
        self.assertEqual(self.asked[0], ("api", f"repos/o/r/actions/artifacts?name=rattle-{COMMIT}&per_page=100"))
        self.assertEqual(self.asked[1], ("api", "repos/o/r/actions/artifacts/7/zip"))
        self.assertIn(COMMIT, self.ran[1])
        self.assertEqual(self.ran[-1][0], str(ROOT / "stack/rattle-std.sh"))
        self.assertEqual(self.said, "")

    def test_a_system_with_no_compiler_is_an_error_and_never_another_compiler(self):
        for system, machine in (("Darwin", "arm64"), ("Linux", "aarch64"), ("Windows", "AMD64")):
            with self.assertRaisesRegex(R.Refused, f"no Rattle compiler for {system} {machine} yet.*Nothing is built with rustc instead"):
                self.fetch(system=system, machine=machine)
            self.assertEqual((self.asked, self.ran), ([], []))

    def test_other_bytes_than_the_named_ones_are_refused_before_anything_runs(self):
        with self.assertRaisesRegex(R.Refused, "SHA-256"):
            self.fetch(data=a_file(), zipped=packed(b"another compiler"))
        self.assertEqual(self.ran, [])

    def test_only_an_artifact_of_a_run_on_main_of_this_repository_counts(self):
        name = f"rattle-{COMMIT}"
        self.assertEqual(R.choose([an_artifact(id=3, head_branch="a-branch"), an_artifact(id=4)], name), 4)
        for other in (an_artifact(head_branch="a-branch"), an_artifact(head_repository_id=2), an_artifact(expired=True),
                      an_artifact(head_repository_id=None, repository_id=None), an_artifact(name="rattle-other"),
                      {"id": 9, "name": name, "expired": False, "workflow_run": None}):
            with self.assertRaisesRegex(R.Refused, "no artifact"):
                R.choose([other], name)

    def test_a_pin_that_github_soon_drops_is_a_warning_on_every_run(self):
        self.fetch(today=datetime.date(2027, 2, 9))
        self.assertIn("::warning::GitHub keeps the pinned Rattle compiler for 20 more days", self.said)
        self.fetch(today=datetime.date(2027, 2, 8))
        self.assertEqual(self.said, "")

    def test_the_folder_must_be_new(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaisesRegex(SystemExit, "name a new one"):
            R.main(["fetch", folder])


class File(unittest.TestCase):
    def problems(self, change, workflows=None):
        data = a_file()
        change(data)
        return R.problems(data, workflows or {})

    def test_the_tree_s_file_keeps_its_rules(self):
        self.assertEqual(R.problems(R.load(), R.tree_workflows()), [])
        self.assertEqual(self.problems(lambda data: None), [])

    def test_the_file_is_written_one_way(self):
        # `pin` rewrites it, so a hand's own layout would come back as a diff of every line.
        self.assertEqual(R.FILE.read_text(encoding="utf-8"), json.dumps(R.load(), indent=2) + "\n")

    def test_a_pin_and_a_sum_must_be_whole(self):
        self.assertEqual(self.problems(lambda d: d["pin"].update(commit="abc1234")), ["pin: `commit` is not a full commit id"])
        self.assertEqual(self.problems(lambda d: d["pin"].update(expires="soon")), ["pin: `expires` is not a day, as in 2027-01-22"])
        self.assertEqual(self.problems(lambda d: d["compilers"][0].update(sha256="")), ["compiler linux: `sha256` is not a SHA-256 sum"])

    def test_an_artifact_is_named_by_the_commit(self):
        self.assertEqual(self.problems(lambda d: d["compilers"][0].update(artifact="rattle-newest")),
                         ["compiler linux: `artifact` does not name the commit, so an old compiler would pass for a new one"])

    def test_a_waiting_row_says_what_it_waits_for(self):
        self.assertEqual(self.problems(lambda d: d["targets"][1].pop("waits_for")),
                         ["target mac: a waiting row says in `waits_for` what it waits for"])

    def test_a_required_row_has_a_compiler_and_a_runner_that_merges_wait_for(self):
        def require_the_mac(d):
            d["targets"][1].update(state="required", waits_for="")
        self.assertEqual(self.problems(require_the_mac), [
            "target mac: a required row names its compiler, and None is none of them",
            "target mac: no merge waits for the runner 'macos-latest' (`merges_wait_for`)"])
        self.assertEqual(self.problems(lambda d: d["targets"][0].update(waits_for="something")), ["target linux: a required row waits for nothing"])

    def test_one_row_is_always_required(self):
        self.assertEqual(self.problems(lambda d: d["targets"][0].update(state="waiting", waits_for="x")),
                         ["no target is required, so nothing would build stack/ with Rattle before a merge"])

    def test_a_name_or_a_system_twice_is_refused(self):
        def twice(d):
            d["compilers"].append(copy.deepcopy(d["compilers"][0]))
            d["targets"].append(copy.deepcopy(d["targets"][1]))
        self.assertEqual(self.problems(twice), ["compiler linux is there twice", "system ('Linux', 'x86_64') is there twice", "target mac is there twice"])

    def test_an_unknown_state_is_refused(self):
        self.assertEqual(self.problems(lambda d: d["targets"][1].update(state="optional")),
                         ["target mac: `state` is 'optional', not one of waiting, required"])

    def test_the_matrix_is_the_required_rows(self):
        self.assertEqual(R.required(a_file()), [{"name": "linux", "runner": "ubuntu-latest"}])
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(R.main(["matrix"]), 0)
        name, rows = said.getvalue().strip().split("=", 1)
        self.assertEqual((name, json.loads(rows)), ("stack_rattle", R.required(R.load())))


RESTORE = "      - uses: actions/cache/restore@abc # v6\n        with:\n          path: rattle/build/rattle\n          key: k\n"


class OneWay(unittest.TestCase):
    def test_a_workflow_that_takes_a_compiler_by_itself_is_refused(self):
        self.assertEqual(R.problems(a_file(), {".github/workflows/new.yml": RESTORE}),
                         [".github/workflows/new.yml takes a compiler from the cache by itself: get it with `rattle_compiler.py fetch`"])
        self.assertEqual(R.problems(a_file(), {".github/workflows/new.yml": RESTORE.replace("rattle/build/rattle", "~/.cargo")}), [])

    def test_the_workflow_that_builds_the_compiler_may_keep_it(self):
        self.assertEqual(R.problems(a_file(), {".github/workflows/bootstrap.yml": RESTORE.replace("/restore", "/save")}), [])

    def test_a_row_of_a_workflow_that_no_longer_does_goes(self):
        data = {**a_file(), "other_ways": {".github/workflows/old.yml": "something", ".github/workflows/new.yml": ""}}
        self.assertEqual(R.problems(data, {".github/workflows/old.yml": "jobs:\n", ".github/workflows/new.yml": RESTORE}), [
            "other_ways: .github/workflows/old.yml no longer takes a compiler by itself, so its row goes",
            "other_ways: .github/workflows/new.yml does not say what it waits for"])


class Workflow(unittest.TestCase):
    TEXT = (ROOT / ".github/workflows/antt.yml").read_text(encoding="utf-8")
    JOB = TEXT.split("\n  stack-rattle:\n")[1].split("\n  repo:\n")[0]

    def test_the_job_has_one_part_for_each_required_row(self):
        self.assertIn("      stack_rattle: ${{ steps.rattle.outputs.stack_rattle }}\n", self.TEXT)
        self.assertIn('        run: python3 -B .github/scripts/rattle_compiler.py matrix >> "$GITHUB_OUTPUT"\n', self.TEXT)
        self.assertIn("        target: ${{ fromJSON(needs.changes.outputs.stack_rattle) }}\n", self.JOB)
        self.assertIn("    runs-on: ${{ matrix.target.runner }}\n", self.JOB)

    def test_the_job_gets_its_compiler_here_and_nowhere_else(self):
        self.assertIn('        run: python3 -B .github/scripts/rattle_compiler.py fetch "$RUNNER_TEMP/rattle"\n', self.JOB)
        for other in ("actions/cache", "download-artifact", "rustup", "cargo"):
            self.assertNotIn(other, self.JOB)

    def test_the_job_may_only_read(self):
        self.assertEqual(re.search(r"    permissions:\n((?:      .*\n)+)", self.JOB)[1],
                         "      contents: read\n      actions: read   # the compiler is an artifact of bootstrap.yml\n")
        self.assertEqual(self.JOB.count("github.token"), 1)
        self.assertNotIn("secrets.", self.JOB)

    def test_the_repo_checks_read_the_file(self):
        self.assertIn("        run: python3 -B .github/scripts/rattle_compiler.py check\n", self.TEXT.split("\n  repo:\n")[1])


if __name__ == "__main__":
    unittest.main()
