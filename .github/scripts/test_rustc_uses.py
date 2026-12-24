# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests of rustc_uses.py. The names of the two programs are put together, so that no line here is a call."""
import unittest

import rustc_uses as U

R, C = "rustc", "cargo"


def count(path, *lines):
    return len(U.calls(path, "\n".join(lines) + "\n"))


class Calls(unittest.TestCase):
    def test_a_call_is_found_in_each_kind_of_file(self):
        for path, line in (("stack/test.sh", f'  {R} "$' + '{flags[@]}" --test src/lib.rs'),
                           ("stack/test.sh", f"{C} build --release"),
                           ("stack/test.sh", f"{C} +nightly test"),
                           ("rattle/tests/x.sh", "$" + "{RUSTC:-" + R + "}"),
                           ("stack/test.ps1", "{ " + R + " @flags --test }"),
                           (".github/workflows/x.yml", f"        run: {R} --version"),
                           ("stack/x/test.py", f'subprocess.run(["{R}", "--edition", "2024"])'),
                           ("stack/x/test.py", f'    "{R}", "--edition", "2024",'),
                           ("stack/x/test.py", f'say("{R}", "--edition")'),
                           ("stack/x/test.py", f'subprocess.run("{C} build", shell=True)'),
                           ("stack/x/src/tests.rs", f'let c = Command::new("{R}")'),
                           ("stack/x/src/main.rt", f'let c = Command::new("{C}")')):
            self.assertEqual(count(path, line), 1, (path, line))

    def test_a_script_without_an_ending_is_read_by_its_first_line(self):
        self.assertEqual(count("stack/tool", "#!/usr/bin/env python3", f'run(["{R}", "-O"])'), 1)
        self.assertEqual(count("stack/tool", "#!/bin/sh", f"{R} -O a.rs"), 1)
        self.assertEqual(count("stack/LICENSE", "text", f"{R} -O a.rs"), 0)

    def test_what_starts_no_program_is_no_call(self):
        for path, line in (("stack/test.sh", f"# {R} --test builds it"),
                           ("stack/test.sh", f"true  # {R} --test builds it"),
                           ("stack/test.sh", f"{C} rattle build"),
                           ("stack/test.sh", f"stack/{C}-rattle/{C}-rattle build"),
                           ("stack/test.sh", f'say "the {R} that builds the checker"'),
                           (".github/workflows/x.yml", f"      - name: {C} test (Windows)"),
                           ("stack/x/test.py", f'found = shutil.which("{R}")'),
                           ("stack/x/test.py", f'RESERVED = ["antt", "{C}", "rattle"]'),
                           ("stack/x/src/tests.rs", f'finding(&findings, "{R}")'),
                           ("stack/README.md", f"{R} --version")):
            self.assertEqual(count(path, line), 0, (path, line))

    def test_antt_is_exempt_and_nothing_else(self):
        for path in ("antt/build.sh", "rattle/bootstrap.sh", "rattle/bootstrap/stage1.sh"):
            self.assertEqual(count(path, f"{R} -O a.rs", f"{C} build"), 0, path)
        for path in ("antt.sh", "stack/antt/build.sh", "rattle/tests/run.sh", "tools/build.sh"):
            self.assertEqual(count(path, f"{R} -O a.rs", f"{C} build"), 2, path)
        self.assertEqual(count("tools/build.sh", f"{C} build -p antt", f"cd antt && {C} build"), 0)
        self.assertEqual(count("tools/build.sh", f"{R} -O antt.rs", f"{C} build -p antthill"), 2)


class Change(unittest.TestCase):
    def test_a_new_rustc_call_fails(self):
        found = U.problems({"a.sh": ["1"], "b.sh": ["1"]}, {"a.sh": ["1", "2"], "b.sh": ["1"]})
        self.assertEqual([p.split(":")[0] for p in found], ["more"])
        self.assertEqual([p.split(":")[0] for p in U.problems({"a.sh": ["1"]}, {"a.sh": ["1"], "new.sh": ["1"]})], ["more"])

    def test_a_removed_call_cannot_return(self):
        found = U.problems({"a.sh": [], "b.sh": ["1", "2"]}, {"a.sh": ["1"], "b.sh": []})
        self.assertEqual([p.split(":")[0] for p in found], ["returned"])

    def test_fewer_the_same_and_a_moved_call_pass(self):
        old = {"a.sh": ["1", "2"], "b.sh": ["1"]}
        for new in (old, {"a.sh": ["1"], "b.sh": []}, {}, {"moved.sh": ["1", "2"], "b.sh": ["1"]}):
            self.assertEqual(U.problems(old, new), [], new)


if __name__ == "__main__":
    unittest.main()
