#!/usr/bin/env python3
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""The calls of rustc and cargo in our scripts may only become fewer.

Open Rattle is built with the Rattle compiler. What still starts rustc is what the Rattle build cannot do yet,
and each such call goes when it can. This counts them in the tracked scripts, workflows and programs of a commit,
builds nothing, and with --base REF refuses:

- more: the commit has more calls than REF;
- returned: a file that REF has with no call has one now, even where another file lost one.

Not counted: antt/, the proof checker, which is Rust; rattle/bootstrap.sh and rattle/bootstrap/, which build it;
and a cargo call elsewhere whose line names antt. "cargo rattle" is our own tool and no call of cargo.

    python3 -B .github/scripts/rustc_uses.py [--base REF] [--list] [--under FOLDER/]

--under counts one folder only: "--under stack/" says how far the stack is from being built by Rattle alone.
"""
import re
import subprocess
import sys

EXEMPT = ("antt/", "rattle/bootstrap/", "rattle/bootstrap.sh")
CARGO_COMMANDS = "add|bench|build|check|clippy|doc|fetch|fmt|install|metadata|miri|run|rustc|test|tree|update|vendor"
# As a word of a shell line, with an argument that a sentence would not have.
SHELL = re.compile(r"(?<![\w./\"'-])(?:rustc(?=\s+(?:-|\"?\$|@))|cargo(?=\s+(?:\+\S+\s+)?(?:-|(?:" + CARGO_COMMANDS
                   + r")\b)))|(?<=:-)rustc(?=\})")
# As the program of a list, of a call that takes its arguments, or of a Command; or as a shell line in quotes.
QUOTED = re.compile(r"(?:(?:\[|^\s*|\bprogram: |\bCommand::new\(|\bRUSTC[\"'], )[\"']|\([\"'](?=\w+[\"'], *&?[\[\"']))"
                    r"(?:rustc|cargo)(?=[\"'](?!\]))|(?<=[\"'])(?:rustc(?=\s+-)|cargo(?=\s+(?:-|(?:"
                    + CARGO_COMMANDS + r")\b)))")
KINDS = {"sh": SHELL, "bash": SHELL, "ps1": SHELL, "yml": SHELL, "yaml": SHELL, "bzl": SHELL,
         "py": QUOTED, "rs": QUOTED, "rt": QUOTED}


def kind(path, text):
    """The pattern for a file, or None for one that starts no program (prose, data)."""
    name = path.rsplit("/", 1)[-1]
    if "." in name:
        found = KINDS.get(name.rsplit(".", 1)[1])
        return None if name.endswith((".yml", ".yaml")) and not path.startswith(".github/workflows/") else found
    first = text.split("\n", 1)[0]
    return None if not first.startswith("#!") else QUOTED if "python" in first else SHELL


def calls(path, text):
    """The lines of a file that call rustc or cargo, one entry a call."""
    pattern = None if path.startswith(EXEMPT) else kind(path, text)
    out = []
    for n, line in enumerate(text.splitlines(), 1) if pattern else ():
        line = re.sub(r"(^|\s)(#|//)(\s.*)?$|^\s*(- )?name: .*", "", line)
        for m in pattern.finditer(line):
            if "cargo" not in m.group() or not re.search(r"\bantt\b", line):
                out.append(f"{path}:{n}: {line.strip()[:120]}")
    return out


def problems(old, new):
    """What a change makes worse: old and new are path -> its calls, with every scanned path of the commit in old."""
    was, now, out = sum(map(len, old.values())), sum(map(len, new.values())), []
    if now > was:
        out.append(f"more: {now} calls of rustc or cargo, and {was} before")
    for path in sorted(new):
        if new[path] and path in old and not old[path]:
            out.append(f"returned: {path} had no call of rustc or cargo and has one again")
    return out


def git(*args, ok=(0,)):
    done = subprocess.run(["git", *args], capture_output=True)
    if done.returncode not in ok:
        raise SystemExit(f"rustc_uses: git {args[0]} failed: {done.stderr.decode(errors='replace').strip()[:300]}")
    return done.stdout.decode("utf-8", "replace")


def tree(ref, under=""):
    """path -> its calls, for every tracked file of a commit; only the files that name one are read."""
    found = {f: [] for f in git("ls-tree", "-rz", "--name-only", ref).split("\0") if f.startswith(under) and f}
    for line in git("grep", "-lIzE", "rustc|cargo", ref, ok=(0, 1)).split("\0"):
        path = line.partition(":")[2]
        if path in found and not path.startswith(EXEMPT):
            found[path] = calls(path, git("show", f"{ref}:{path}"))
    return found


def main(argv):
    def option(name):
        return argv[argv.index(name) + 1] if name in argv else None
    under = option("--under") or ""
    new = tree("HEAD", under)
    if "--list" in argv:
        print("\n".join(line for path in sorted(new) for line in new[path]))
    base = option("--base")
    old = tree(base, under) if base else new
    wrong = problems(old, new)
    for line in wrong:
        print(f"rustc_uses: {line}", file=sys.stderr)
    if wrong:
        before = {line.split(": ", 1)[1] for lines in old.values() for line in lines}
        for path in sorted(new):
            for line in new[path]:
                if line.split(": ", 1)[1] not in before:
                    print(f"rustc_uses:   {line}", file=sys.stderr)
        print("rustc_uses: build it with the Rattle compiler (stack/rattle.sh); rustc builds antt/ and nothing new",
              file=sys.stderr)
        return 1
    print(f"rustc_uses: ok ({sum(map(len, new.values()))} calls of rustc or cargo left, "
          f"in {sum(map(bool, new.values()))} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
