"""Tests for landing_proofs.py: which proofs a change needs, and which runs count."""
import ast
import contextlib
import datetime as dt
import io
import re
import subprocess
import unittest
from unittest import mock

import landing_proofs as L
import prove_crates

HEAD, OLD, MAIN, OTHER = "a" * 40, "b" * 40, "c" * 40, "d" * 40
LIBRARY = 'rattle_library(name = "x")\n'
BUILDS = {
    "rattle/library/std": LIBRARY,
    "rattle/library/core": LIBRARY,
    "rattle/library/std/tests/fs": LIBRARY,
    "rattle/compiler": 'rattle_logic(name = "logic", libraries = {})\n',
    "rattle/compiler/cli": LIBRARY,
    "rattle/compiler/cli/rattle": 'rattle_binary(name = "rattle")\n',
    "rattle/compiler/cli/listing": 'rattle_binary(name = "listing", proved = False)\n',
    "rattle/compiler/lemmas": 'antt_library(name = "lemmas")\n',
}


def read(path):
    return BUILDS.get(path.removesuffix("/BUILD.bazel"))


def run(crates, commit=HEAD, conclusion="success", scripts=MAIN):
    return {"display_title": f"prove {crates} at {commit}", "conclusion": conclusion, "head_sha": scripts}


class Needed(unittest.TestCase):
    def needs(self, *files):
        return L.crates(files, read)

    def test_a_rattle_file_needs_its_own_crate(self):
        self.assertEqual(self.needs("rattle/library/std/src/fs/mod.rt", "rattle/compiler/cli/rattle/proofs/A/B.antt",
                                    "rattle/compiler/cli/specs/A.antt"),
                         ["compiler/cli", "compiler/cli/rattle", "library/std"])

    def test_antt_needs_the_proof_of_the_standard_library(self):
        for path in ("antt/crates/antt-values/src/read.rs", "antt/lib/std/Nat.antt"):
            self.assertEqual(self.needs(path), ["library/std"], path)

    def test_what_no_proof_reads_needs_none(self):
        self.assertEqual(self.needs(
            "antt/crates/antt-values/tests/read.rs", "antt/docs/lib/a.md", "stack/ui/src/lib.rs", "rattle/library/std/README.md",
            "rattle/library/std/tests/fs/src/main.rt", "rattle/compiler/cli/listing/src/main.rt", "rattle/docs/a.rt"), [])

    def test_a_third_party_file_belongs_to_the_crate_it_is_in(self):
        self.assertEqual(self.needs("rattle/library/third_party/rust/core/src/option.rt",
                                    "rattle/third_party/llvm/compiler/cli/src/a.rt"), ["compiler/cli", "library/core"])

    def test_a_library_of_lemmas_needs_a_crate_that_is_proved_with_it(self):
        self.assertEqual(self.needs("rattle/compiler/lemmas/src/A.antt"), [L.WITH_ALL_LEMMAS])


class RealTree(unittest.TestCase):
    def test_the_crate_that_stands_for_the_lemmas_is_proved_with_all_of_them(self):
        build = (L.ROOT / "rattle" / L.WITH_ALL_LEMMAS / "BUILD.bazel").read_text()
        self.assertIn('logic = "//compiler:logic"', build)
        text = (L.ROOT / "rattle/compiler/BUILD.bazel").read_text()
        logic = next(ast.literal_eval(it.value) for call in ast.walk(ast.parse(text)) if isinstance(call, ast.Call)
                     for it in call.keywords if it.arg == "libraries"
                     and any(k.arg == "name" and k.value.value == "logic" for k in call.keywords))
        listed = {label.split(":")[0] for label in logic}
        for path in sorted((L.ROOT / "rattle/compiler").rglob("BUILD.bazel")):
            folder = path.parent.relative_to(L.ROOT / "rattle").as_posix()
            if "tests" not in folder.split("/") and any(rule in L.LEMMA_RULES for rule, _ in L.rules(path.read_text())):
                self.assertIn(f"//{folder}", listed)

    def test_every_source_file_has_an_answer_that_prove_crates_can_take(self):
        def real(path):
            file = L.ROOT / path
            return file.read_text() if file.is_file() else None
        found = L.crates(sorted(p.relative_to(L.ROOT).as_posix() for top in ("compiler", "library")
                                for end in ("rt", "antt") for p in (L.ROOT / "rattle" / top).rglob(f"src/*.{end}")), real)
        self.assertLess({"library/std", "library/core", "compiler/cli", "compiler/cli/rattle", "compiler/typeck"}, set(found))
        prove_crates.machines(" ".join(found))
        for crate in found:
            build = (L.ROOT / "rattle" / crate / "BUILD.bazel").read_text()
            names = [rule for rule, _ in L.rules(build) if rule in L.CRATE_RULES]
            self.assertEqual(len(names), 1, crate)

    def test_the_title_is_the_run_name_of_the_workflow(self):
        text = (L.ROOT / ".github/workflows/prove-crates.yml").read_text()
        name = re.search(r"^run-name: (.*)$", text, re.M)[1]
        title = name.replace("${{ inputs.crates }}", "a/b c, d").replace("${{ inputs.commit }}", HEAD)
        self.assertEqual(L.TITLE.fullmatch(title).groups(), ("a/b c, d", HEAD))


class Runs(unittest.TestCase):
    def passed(self, *runs, heads=(HEAD,)):
        return L.passed("o/r", heads, MAIN.__eq__, lambda path: [{"workflow_runs": list(runs)}])

    def test_runs_that_passed_at_the_commit_add_up(self):
        self.assertEqual(self.passed(run("library/std"), run("compiler/cli compiler/cli/rattle,compiler/typeck, library/os")),
                         {"library/std", "compiler/cli", "compiler/cli/rattle", "compiler/typeck", "library/os"})

    def test_a_run_of_another_commit_does_not_count(self):
        self.assertEqual(self.passed(run("library/std", OLD)), set())
        self.assertEqual(self.passed(run("library/std", OLD), heads=(HEAD, OLD)), {"library/std"})

    def test_a_run_that_did_not_pass_does_not_count(self):
        for conclusion in (None, "failure", "cancelled", "skipped"):
            self.assertEqual(self.passed(run("library/std", conclusion=conclusion)), set(), conclusion)

    def test_a_run_with_scripts_that_are_not_mains_does_not_count(self):
        self.assertEqual(self.passed(run("library/std", scripts=OTHER)), set())

    def test_only_passed_runs_of_the_last_days_are_asked_for(self):
        asked = []
        L.passed("o/r", [HEAD], MAIN.__eq__, lambda path: asked.append(path) or [], dt.date(2026, 12, 24))
        self.assertEqual(asked, ["repos/o/r/actions/workflows/prove-crates.yml/runs"
                                 "?status=success&created=%3E%3D2026-11-24&per_page=100"])


class Verdict(unittest.TestCase):
    FILES = ["rattle/library/std/src/fs.rt", "rattle/compiler/cli/src/lib.rt"]

    def judged(self, runs, files=None, heads=(HEAD,), ask=None):
        def shown(*args):
            text = read(args[1].partition(":")[2]) if args[0] == "show" else None
            fine = text is not None if args[0] == "show" else args[2] == MAIN
            return subprocess.CompletedProcess(args, 0 if fine else 1, text or "", "")
        with mock.patch.object(L, "git", shown), contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(L.review_hold, "same_change", return_value=list(heads)):
            code = L.main("o/r", "main", MAIN, HEAD, self.FILES if files is None else files,
                          ask or (lambda path: [{"workflow_runs": runs}]))
        return code, out.getvalue()

    def test_proved_code_waits_for_every_crates_run(self):
        self.assertEqual(self.judged([run("library/std, compiler/cli")])[0], 0)
        code, out = self.judged([run("compiler/cli")])
        self.assertEqual(code, 1)
        self.assertIn(f'gh workflow run prove-crates.yml -f commit={HEAD} -f crates="library/std"', out)

    def test_a_proof_from_before_a_clean_merge_of_main_counts(self):
        runs = [run("library/std", OLD), run("compiler/cli")]
        self.assertEqual(self.judged(runs)[0], 1)
        self.assertEqual(self.judged(runs, heads=(HEAD, OLD))[0], 0)

    def test_a_change_without_proofs_asks_github_nothing(self):
        def ask(path):
            raise AssertionError(path)
        self.assertEqual(self.judged([], ["stack/ui/src/lib.rs"], ask=ask)[0], 0)

    def test_runs_that_cannot_be_read_hold_the_landing(self):
        def ask(path):
            raise subprocess.CalledProcessError(1, "gh")
        self.assertEqual(self.judged([], ask=ask)[0], 2)

    def test_the_command_is_one_that_the_workflow_takes(self):
        crates = [f"compiler/c{i}" for i in range(9)]
        asked = re.search(r'crates="(.*)"', L.command(crates, HEAD))[1]
        groups = prove_crates.machines(asked)
        self.assertEqual(len(groups), L.MACHINES)
        self.assertEqual(sorted(it for group in groups for it in group), crates)


if __name__ == "__main__":
    unittest.main()
