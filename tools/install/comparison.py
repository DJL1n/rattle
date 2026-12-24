#!/usr/bin/env python3
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Choose the two bootstrap runs for the release's outside-project test.

The packaged compiler can come from a run on the tag itself. Its run ID and
digest are fixed by release.yml. For the other side use the newest earlier
source build of another commit on main that still has its compiler.
"""
import json
import os
import re
import subprocess
import sys


def gh(path):
    return json.loads(subprocess.check_output(["gh", "api", path]))


def pair(repo, number, commit, api=gh):
    if not re.fullmatch(r"[1-9][0-9]*", number) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("the package must name its bootstrap run and commit")
    actions = f"repos/{repo}/actions"

    def eligible(run):
        return (run["path"].partition("@")[0] == ".github/workflows/bootstrap.yml"
                and run["event"] in ("schedule", "workflow_dispatch")
                and (run["head_repository"] or {}).get("full_name") == repo
                and run["conclusion"] == "success" and run["run_attempt"] == 1)

    new = api(f"{actions}/runs/{number}")
    if not eligible(new) or str(new["id"]) != number or new["head_sha"] != commit:
        raise ValueError(f"run {number} is not the successful first bootstrap attempt at {commit}")

    candidates = []
    for event in ("schedule", "workflow_dispatch"):
        url = f"{actions}/workflows/bootstrap.yml/runs?branch=main&event={event}&status=success"
        page = 1
        while True:
            runs = api(f"{url}&per_page=100&page={page}")["workflow_runs"]
            candidates.extend(run for run in runs if eligible(run) and run["head_branch"] == "main"
                              and run["head_sha"] != commit and run["created_at"] < new["created_at"])
            if len(runs) < 100:
                break
            page += 1

    # A successful from=last run can have a different upload or none at all.
    # The first release can have a baseline from before the upload records.
    for run in sorted(candidates, key=lambda r: (r["created_at"], r["id"]), reverse=True):
        name = "rattle-" + run["head_sha"]
        listing = api(f"{actions}/runs/{run['id']}/artifacts?name={name}")
        live = [it for it in listing["artifacts"] if it["name"] == name and not it["expired"]]
        if len(live) == 1:
            return {"last": {"run": run["id"], "commit": run["head_sha"]},
                    "new": {"run": new["id"], "commit": commit}}
    raise ValueError("no earlier source build of a different commit on main still has its compiler")


if __name__ == "__main__":
    try:
        print(json.dumps(pair(os.environ["GH_REPO"], os.environ["NEW"], os.environ["GITHUB_SHA"])))
    except ValueError as error:
        sys.exit(f"::error::{error}")
