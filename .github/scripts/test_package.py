"""rattle/tools/package.sh makes a compiler package, and bootstrap.yml runs the tests of cargo rattle with it."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "rattle/tools/package.sh"
CRATES = ["core", "os", "access", "heap", "global", "alloc", "std"]
# Writes each output it is asked for, and refuses an input that is not there yet.
STAND_IN = r"""#!/bin/bash
set -eu
echo "$*" >> "$0.calls"
[ "$1 $5" != "${FAIL:-}" ] || exit 3
while [ $# -gt 0 ]; do
  case $1 in
    --output | --codegen-output | --export-output) echo made > "$2"; shift ;;
    *.rti | *.rtc | *.rtb | *.rtg | *.rs | *.rt) [ -f "$1" ] || { echo "no $1" >&2; exit 4; } ;;
  esac
  shift
done
"""


NEW_BASH = subprocess.run(["bash", "-c", "[ ${BASH_VERSINFO[0]} -ge 4 ]"]).returncode == 0


@unittest.skipUnless(NEW_BASH, "needs bash 4 or newer")
class Package(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.compiler = self.tmp / "compiler"
        self.compiler.write_text(STAND_IN, encoding="utf-8")
        self.compiler.chmod(0o755)
        self.out = self.tmp / "package"

    def run_script(self, *arguments, fail=""):
        return subprocess.run(["bash", str(SCRIPT), *map(str, arguments)], capture_output=True, text=True,
                              env={"PATH": os.environ["PATH"], "FAIL": fail})

    def test_the_package_has_the_compiler_and_every_file_of_each_library_crate(self):
        done = self.run_script(self.compiler, self.out)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(sorted(p.name for p in (self.out / "std").iterdir()),
                         sorted(c + "." + kind for c in CRATES for kind in ("rti", "rtc", "rtb", "rtg", "rts")))
        self.assertEqual((self.out / "rattle").read_bytes(), self.compiler.read_bytes())
        calls = (self.tmp / "compiler.calls").read_text(encoding="utf-8").splitlines()
        self.assertEqual([c.split()[0] for c in calls], ["interface", "bodies", "object"] * len(CRATES))

    def test_a_step_that_fails_leaves_no_compiler(self):
        done = self.run_script(self.compiler, self.out, fail="bodies heap")
        self.assertEqual(done.returncode, 3, done.stderr)
        self.assertFalse((self.out / "rattle").exists())

    def test_wrong_arguments_are_refused(self):
        self.out.mkdir()
        plain = self.tmp / "plain"
        plain.write_text("", encoding="utf-8")
        for arguments, message in (((self.compiler,), "usage"), ((plain, self.tmp / "new"), "is not a program"),
                                   ((self.compiler, self.out), "exists already")):
            done = self.run_script(*arguments)
            self.assertEqual(done.returncode, 2)
            self.assertIn(message, done.stderr)
        self.assertEqual(list(self.out.iterdir()), [])


class Workflow(unittest.TestCase):
    def test_the_bootstrap_runs_the_tests_of_cargo_rattle_with_its_compiler(self):
        text = (ROOT / ".github/workflows/bootstrap.yml").read_text(encoding="utf-8")
        job = text[text.index("\n  tools:\n"):]
        self.assertIn("needs: second\n", job)
        self.assertRegex(job, r'rattle/tools/package\.sh "\$COMPILER" "\$PACKAGE"')
        step = job[job.index("- name: The tests of cargo rattle"):]
        self.assertIn("shell: bash\n", step, "without it a failure is lost in the pipe to tee")
        self.assertIn("RATTLE_COMPILER: ${{ runner.temp }}/package\n", step)
        self.assertRegex(step, r"unittest discover -s tests -v 2>&1 \| tee")

    def test_every_skip_for_want_of_a_compiler_is_seen(self):
        pattern = re.search(r"grep '([^']+)'", (ROOT / ".github/workflows/bootstrap.yml").read_text(encoding="utf-8"))
        found = 0
        for path in (ROOT / "stack/cargo-rattle/tests").glob("test_*.py"):
            for skip in re.findall(r'@unittest\.skipUnless\(REAL\b(?:[^"]*"linux")?[^"]*"([^"]+)"',
                                   path.read_text(encoding="utf-8")):
                found += 1
                self.assertRegex("... skipped '%s'" % skip, pattern[1], path.name)
        self.assertGreaterEqual(found, 5)


if __name__ == "__main__":
    unittest.main()
