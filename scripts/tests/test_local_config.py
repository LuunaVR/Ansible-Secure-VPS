import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import local_config as lc  # noqa: E402

CANARY = "zebra-" + "node-" + "9"


class LocalConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        t = os.path.join(self.root, "templates", "local")
        os.makedirs(os.path.join(t, "environment"))
        os.makedirs(os.path.join(t, "secrets"))
        with open(os.path.join(t, "manifest.txt"), "w") as fh:
            fh.write("# test manifest\nrequired environment/vars.yml\nvariable environment/vars.yml host_name\noptional notes.txt\nrequired secrets/hook.env\n")
        with open(os.path.join(t, "environment", "vars.example.yml"), "w") as fh:
            fh.write("host_name: replace-me\n")
        with open(os.path.join(t, "secrets", "hook.env.example"), "w") as fh:
            fh.write("HOOK=https://example.com/replace-me\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_init_creates_the_structure_from_the_templates_and_never_overwrites(self):
        created, kept = lc.init(self.root)
        self.assertIn(os.path.join("local", "environment", "vars.yml"), created)
        self.assertIn(os.path.join("local", "secrets", "hook.env"), created)
        self.assertNotIn("CLAUDE.md", created)  # there is no tracked template for an agent instruction file
        with open(os.path.join(self.root, "local", "environment", "vars.yml"), "w") as fh:
            fh.write(f"host_name: {CANARY}\n")
        created, kept = lc.init(self.root)
        self.assertEqual(created, [])
        self.assertIn(os.path.join("local", "environment", "vars.yml"), kept)
        self.assertIn(CANARY, open(os.path.join(self.root, "local", "environment", "vars.yml")).read())  # the user's file was not overwritten

    def test_agent_instructions_are_restored_only_from_the_local_master(self):
        lc.init(self.root)
        self.assertFalse(os.path.exists(os.path.join(self.root, "CLAUDE.md")))
        with open(os.path.join(self.root, "local", "agent-instructions.md"), "w") as fh:
            fh.write("instructions\n")
        created, _ = lc.init(self.root)
        self.assertEqual(created, ["CLAUDE.md"])
        with open(os.path.join(self.root, "CLAUDE.md"), "w") as fh:
            fh.write("edited\n")
        lc.init(self.root)
        self.assertEqual(open(os.path.join(self.root, "CLAUDE.md")).read(), "edited\n")  # an existing file is never overwritten

    def test_check_reports_untouched_templates_missing_files_and_variables(self):
        problems, _ = lc.check(self.root)
        self.assertTrue(any("missing" in p for p in problems))
        lc.init(self.root)
        problems, _ = lc.check(self.root)
        self.assertTrue(any("untouched template" in p for p in problems))
        with open(os.path.join(self.root, "local", "environment", "vars.yml"), "w") as fh:
            fh.write("other: 1\n")
        with open(os.path.join(self.root, "local", "secrets", "hook.env"), "w") as fh:
            fh.write("HOOK=value\n")
        problems, _ = lc.check(self.root)
        self.assertEqual([p for p in problems if "variable not defined" in p], ["variable not defined: host_name (local/environment/vars.yml)"])
        with open(os.path.join(self.root, "local", "environment", "vars.yml"), "w") as fh:
            fh.write(f"host_name: {CANARY}\n")
        problems, notes = lc.check(self.root)
        self.assertEqual(problems, [])
        self.assertTrue(any("notes.txt" in n for n in notes))  # an optional file is only a note

    def test_unparseable_files_are_reported(self):
        lc.init(self.root)
        with open(os.path.join(self.root, "local", "environment", "vars.yml"), "w") as fh:
            fh.write("host_name: [unclosed\n")
        problems, _ = lc.check(self.root)
        self.assertTrue(any("does not parse" in p for p in problems))

    def test_output_never_contains_a_value(self):
        lc.init(self.root)
        with open(os.path.join(self.root, "local", "environment", "vars.yml"), "w") as fh:
            fh.write(f"host_name: {CANARY}\nsecret_token: {CANARY}\n")
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "local_config.py"), "check", "--root", self.root], capture_output=True, text=True)
        self.assertNotIn(CANARY, p.stdout + p.stderr)

    @unittest.skipIf(os.name == "nt", "file permissions are verified on Linux and macOS")
    def test_world_readable_files_are_reported(self):
        lc.init(self.root)
        os.chmod(os.path.join(self.root, "local", "environment", "vars.yml"), 0o644)
        problems, _ = lc.check(self.root)
        self.assertTrue(any("not private" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
