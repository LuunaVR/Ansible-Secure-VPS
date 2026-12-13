"""The baseline removes the setuid bit from tools a server does not need it on (Ubuntu 26.04 images ship ntfs-3g that way), keeps the tool
installed, and records the change with dpkg-statoverride so package updates keep it. The task's own shell script runs here against fake commands."""
import os
import stat
import subprocess
import tempfile
import unittest

from _helpers import environment, find_bash, posix, role_defaults, task_named

BASH = find_bash()
TASK = "Setuid bit removed from tools that do not need it on a server"


def script_for(path):
    body = task_named("base_packages", TASK)["ansible.builtin.shell"]
    env = environment()
    env.filters["quote"] = lambda v: "'" + str(v).replace("'", "'\\''") + "'"
    return env.from_string(body).render(item=path)


@unittest.skipUnless(BASH, "needs bash")
class SetuidRemovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.bin = os.path.join(self.dir, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(self.dir, "calls.log")
        self.target = os.path.join(self.dir, "ntfs-3g")
        with open(self.target, "w", encoding="utf-8") as fh:
            fh.write("binary\n")
        self.mode("4755")
        self.fake("stat", f'case "$2" in %a) cat "{posix(self.dir)}/mode";; %U) echo root;; %G) echo root;; esac')
        self.fake("dpkg-statoverride", (
            f'echo "dpkg-statoverride $*" >> "{posix(self.log)}"\n'
            f'if [ "$1" = "--list" ]; then [ -f "{posix(self.dir)}/override" ]; exit; fi'
        ))

    def tearDown(self):
        self.tmp.cleanup()

    def mode(self, value):
        with open(os.path.join(self.dir, "mode"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(value + "\n")

    def fake(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("#!/bin/bash\n" + body + "\n")
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    def run_task(self, path=None):
        program = 'PATH="$1:$PATH"; eval "$2"'
        done = subprocess.run([BASH, "-c", program, "runner", posix(self.bin), script_for(posix(path or self.target))],
                              capture_output=True, text=True, timeout=30)
        calls = open(self.log, encoding="utf-8").read() if os.path.exists(self.log) else ""
        return done.returncode, done.stdout, calls

    def test_the_setuid_bit_is_removed_with_an_override_that_keeps_the_other_permissions(self):
        rc, out, calls = self.run_task()
        self.assertEqual(rc, 0, out)
        self.assertIn("setuid removed", out)
        self.assertIn(f"dpkg-statoverride --update --add root root 0755 {posix(self.target)}", calls)

    def test_a_file_without_the_setuid_bit_is_left_alone(self):
        self.mode("755")
        rc, out, calls = self.run_task()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("setuid removed", out)
        self.assertNotIn("--add", calls)

    def test_an_existing_override_is_respected(self):
        open(os.path.join(self.dir, "override"), "w").close()
        rc, out, calls = self.run_task()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("--add", calls)

    def test_a_tool_that_is_not_installed_is_skipped(self):
        rc, out, calls = self.run_task(os.path.join(self.dir, "missing"))
        self.assertEqual(rc, 0, out)
        self.assertEqual(calls, "")

    def test_ntfs_3g_is_covered_by_default_and_the_list_drives_the_task(self):
        self.assertEqual(role_defaults("base_packages")["base_packages_setuid_removed"], ["/usr/bin/ntfs-3g"])
        task = task_named("base_packages", TASK)
        self.assertEqual(task["loop"], "{{ base_packages_setuid_removed }}")
        self.assertEqual(task["changed_when"], "'setuid removed' in base_packages__setuid.stdout")


if __name__ == "__main__":
    unittest.main()
