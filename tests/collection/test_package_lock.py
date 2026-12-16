"""A new server runs its own first-boot updates (unattended-upgrades) and holds the package lock for several minutes. The apt module waits only 60 s
by default and then fails the run, so every apt task in every role must wait longer. This fails when a task loses the wait or a new apt task is added
without it."""
import glob
import os
import unittest

import yaml

from _helpers import ROOT, flatten

MINIMUM_WAIT = 600


class PackageLockTests(unittest.TestCase):
    def apt_tasks(self):
        found = []
        for path in sorted(glob.glob(os.path.join(ROOT, "roles", "*", "tasks", "*.yml"))):
            with open(path, encoding="utf-8") as fh:
                for task in flatten(yaml.safe_load(fh)):
                    if "ansible.builtin.apt" in task:
                        found.append((os.path.relpath(path, ROOT).replace("\\", "/"), task))
        return found

    def test_there_are_apt_tasks_to_check(self):
        self.assertGreaterEqual(len(self.apt_tasks()), 7)

    def test_every_apt_task_waits_for_the_package_lock(self):
        for path, task in self.apt_tasks():
            wait = task["ansible.builtin.apt"].get("lock_timeout")
            self.assertIsInstance(wait, int, f"{path}: '{task.get('name')}' has no lock_timeout (the default is 60 s)")
            self.assertGreaterEqual(wait, MINIMUM_WAIT, f"{path}: '{task.get('name')}' waits only {wait} s for the package lock")


if __name__ == "__main__":
    unittest.main()
