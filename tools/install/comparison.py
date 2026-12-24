#!/usr/bin/env python3
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Choose the two bootstrap runs for the release's outside-project test.

The packaged compiler can come from a run on the tag itself. Its run ID and
digest are fixed by release.yml. For the other side use the newest earlier
source build of another commit on main that still has its compiler.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def gh(path):
    return json.loads(subprocess.check_output(["gh", "api", path]))


def pages(api, url, field):
    page = 1
    while True:
        rows = api(f"{url}per_page=100&page={page}")[field]
        yield from rows
        if len(rows) < 100:
            return
        page += 1


def baseline(repo, run, api):
    """Identify an earlier source upload before downloading it by ID."""
    number, commit = run["id"], run["head_sha"]
    url = f"repos/{repo}/actions/runs/{number}"
    name = "rattle-" + commit
    assets = [a for a in pages(api, f"{url}/artifacts?name={name}&", "artifacts") if a["name"] == name]
    if not assets or all(a["expired"] for a in assets):
        return None
    if len(assets) != 1:
        raise ValueError(f"run {number} has more than one {name}")
    jobs = [j for j in pages(api, f"{url}/attempts/1/jobs?", "jobs") if j["conclusion"] == "success"]
    source = [j for j in jobs if j["name"] == "stages 2 to 5"]
    cached = any(j["name"] in ("with the last compiler", "with the last compiler / compiler") for j in jobs)
    if cached and not source:
        return None
    if cached or len(source) != 1:
        raise ValueError(f"expected one source job in run {number}")
    asset = assets[0]
    digest = re.fullmatch(r"sha256:([0-9a-f]{64})", asset.get("digest") or "")
    if not digest:
        raise ValueError(f"missing or invalid digest for {name}")
    records = [s for s in source[0]["steps"] if s["name"].startswith("Compiler artifact ")]
    if records:
        expected = f"Compiler artifact {asset['id']} {digest[1]}"
        valid = len(records) == 1 and records[0]["conclusion"] == "success" and records[0]["name"] == expected
    else:
        # Allow a historical baseline only if its workflow did not record
        # uploads yet. Never give that exception to the packaged compiler.
        workflow = api(f"repos/{repo}/contents/.github/workflows/bootstrap.yml?ref={commit}")
        text = base64.b64decode(workflow["content"])
        uploads = [s for s in source[0]["steps"] if s["conclusion"] == "success"
                   and s["name"].startswith("Run actions/upload-artifact@")]
        valid = (b"Stages 2 to 5" in text and b"Compiler artifact " not in text and len(uploads) == 1
                 and uploads[0]["started_at"] <= asset["created_at"] <= uploads[0]["completed_at"])
    if not valid:
        raise ValueError(f"missing or mismatched build record for {name} in run {number}")
    return {"run": number, "commit": commit, "artifact": asset["id"], "sha256": digest[1]}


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
        url = f"{actions}/workflows/bootstrap.yml/runs?branch=main&event={event}&status=success&"
        candidates.extend(run for run in pages(api, url, "workflow_runs") if eligible(run)
                          and run["head_branch"] == "main" and run["head_sha"] != commit
                          and run["created_at"] < new["created_at"])

    for run in sorted(candidates, key=lambda r: (r["created_at"], r["id"]), reverse=True):
        last = baseline(repo, run, api)
        if last:
            return {"last": last, "new": {"run": new["id"], "commit": commit, "artifact": "rattle-" + commit}}
    raise ValueError("no earlier source build of a different commit on main still has its compiler")


def unpack(archive, expected, binary):
    digest = hashlib.sha256()
    with archive.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError("the earlier compiler zip does not match its SHA-256")
    with zipfile.ZipFile(archive) as z:
        if z.namelist() != ["rattle"]:
            raise ValueError("the earlier compiler zip must contain just rattle")
        binary.parent.mkdir(parents=True, exist_ok=True)
        with z.open("rattle") as src, binary.open("xb") as dst:
            shutil.copyfileobj(src, dst)


def prepare(repo, number, commit):
    chosen = pair(repo, number, commit)
    last = chosen["last"]
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "compiler.zip"
        path = f"repos/{repo}/actions/artifacts/{last['artifact']}/zip"
        with archive.open("wb") as f:
            subprocess.run(["gh", "api", path], stdout=f, check=True)
        unpack(archive, last["sha256"], Path("compilers/last/rattle"))
    return chosen


if __name__ == "__main__":
    try:
        print(json.dumps(prepare(os.environ["GH_REPO"], os.environ["NEW"], os.environ["GITHUB_SHA"])))
    except ValueError as error:
        sys.exit(f"::error::{error}")
