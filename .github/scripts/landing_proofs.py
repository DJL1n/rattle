#!/usr/bin/env python3
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Which proofs a pull request needs before it lands, and whether prove-crates.yml has passed them.

No check of a pull request runs these proofs: they take hours. So a change could be green and break one
(MISTAKES: landed-before-its-proof-ran). This owns the two answers:

  crates()   the crates whose proof reads a changed file:
             - a .rt or .antt file of rattle/compiler or rattle/library: its crate, the nearest folder up with a
               BUILD.bazel that declares one. A file under third_party/NAME/ belongs to the crate whose path follows.
               Crates in a tests folder and those with `proved = False` prove nothing that ships.
             - a library of lemmas has no proof run of its own. One crate that is proved with all of them stands for it.
             - antt's own code (antt/crates/*/src, antt/lib): library/std, the largest proof that antt checks.
  passed()   the crates of prove-crates.yml runs that passed at the pull request's head, or at an earlier head since
             which the base branch was only merged in: rattle/ and antt/ are then what git makes of the two sides.
             The run must have used the base branch's own scripts, or a branch could say of itself that it passed.

Read by trusted_base.py, a required check. So it holds for every way of merging: land-pr.sh, the merge bot, and the
button on GitHub.

Usage: landing_proofs.py REPO BRANCH BASE_REV HEAD_REV     (exit 0: proved or none needed, 1: missing, 2: not readable)
"""
import ast
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

import review_hold

ROOT = Path(__file__).resolve().parents[2]
PROVED_FOLDERS = ("antt", "rattle")
ANTT = re.compile(r"antt/(crates/[^/]+/src|lib)/")
THIRD_PARTY = re.compile(r"third_party/[^/]+/")
CRATE_RULES = {"rattle_library", "rattle_binary", "printed_crate"}
LEMMA_RULES = {"antt_library"}
WITH_ALL_LEMMAS = "compiler/backend/passes/statics/executable"  # its logic is //compiler:logic
STD = "library/std"
TITLE = re.compile(r"prove (.+) at ([0-9a-f]{40})")  # the run-name of prove-crates.yml
DAYS = 30
MACHINES = 4  # to ask for at once; more would keep other pull requests waiting


def rules(build):
    """(rule, whether it is proved) for each rule that the text of a BUILD.bazel declares."""
    return [(call.func.id, not any(it.arg == "proved" and getattr(it.value, "value", None) is False
                                   for it in call.keywords))
            for call in ast.walk(ast.parse(build)) if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)]


def crate(path, read):
    """The crate whose proof reads this file, or None. read: a path -> its text at the head, or None."""
    if ANTT.match(path):
        return STD
    folders = THIRD_PARTY.sub("", path.removeprefix("rattle/")).split("/")[:-1]
    if not path.startswith("rattle/") or not path.endswith((".rt", ".antt")) or folders[:1] not in (["compiler"], ["library"]):
        return None
    while len(folders) > 1:
        build = read(f"rattle/{'/'.join(folders)}/BUILD.bazel")
        if build is not None:
            declared = rules(build)
            if "tests" in folders:
                return None
            if any(rule in CRATE_RULES and proved for rule, proved in declared):
                return "/".join(folders)
            return WITH_ALL_LEMMAS if any(rule in LEMMA_RULES for rule, _ in declared) else None
        folders.pop()
    return None


def crates(files, read):
    return sorted({it for path in files if (it := crate(path, read))})


def passed(repo, heads, ours, ask, today=None):
    """The crates that passed at one of these heads. ours: whether a commit's scripts are the base branch's."""
    since = (today or dt.date.today()) - dt.timedelta(days=DAYS)
    found = set()
    for page in ask(f"repos/{repo}/actions/workflows/prove-crates.yml/runs"
                    f"?status=success&created=%3E%3D{since}&per_page=100"):
        for run in page["workflow_runs"]:
            title = TITLE.fullmatch(run["display_title"])
            if title and title[2] in heads and run["conclusion"] == "success" and ours(run["head_sha"]):
                found |= set(re.split(r"[\s,]+", title[1].strip()))
    return found


def command(needed, head):
    """What starts the proofs of these crates."""
    machines = [" ".join(needed[i::MACHINES]) for i in range(min(MACHINES, len(needed)))]
    return f'gh workflow run prove-crates.yml -f commit={head} -f crates="{", ".join(machines)}"'


def missing(repo, branch, files, head, read, ours, ask):
    """The crates that need a proof run that passed, and have none."""
    needed = set(crates(files, read))
    if needed:
        needed -= passed(repo, [head], ours, ask)
    if needed:
        earlier = review_hold.same_change(repo, head, branch, ask, PROVED_FOLDERS)[1:]
        needed -= passed(repo, earlier, ours, ask) if earlier else set()
    return sorted(needed)


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def main(repo, branch, base, head, files, ask=review_hold.pages):
    def read(path):
        said = git("show", f"{head}:{path}")
        return said.stdout if said.returncode == 0 else None

    def ours(sha):
        return git("merge-base", "--is-ancestor", sha, base).returncode == 0

    try:
        lacking = missing(repo, branch, files, head, read, ours, ask)
    except (subprocess.CalledProcessError, SyntaxError, ValueError, KeyError, IndexError, TypeError) as error:
        print(f"::error::The proof runs of {head[:9]} could not be read, so it is not free to land: {error!r}")
        return 2
    if not lacking:
        return 0
    print(f"::error::This changes what {', '.join(lacking)} proves, and no passed run of prove-crates.yml has it at "
          f"{head[:9]} (CICD.yaml, a-proof-passes-before-the-landing). Someone who may push here starts it, and "
          f"runs this check again when it has passed:%0A  {command(lacking, head)}%0A"
          "For the commit of a fork, add --ref and a branch of this repository that stands at a commit of main.")
    return 1


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__.strip())
    import trusted_base
    changed = trusted_base.changed_files(*sys.argv[3:])
    if changed is None:
        sys.exit("landing-proofs: it does not merge cleanly into its base; merge main into it first")
    sys.exit(main(*sys.argv[1:4], trusted_base.commit(sys.argv[4]), changed))
