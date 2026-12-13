"""A skipped task still overwrites its registered variable, with a result that has no stdout, rc or stat.

The first real firewall run failed on this: a second `ufw show added` that only ran with an opt-in flag was skipped by default, replaced the first
listing, and the next task, which reads `.stdout`, stopped with an error. Simulated commands cannot show it, so it is checked structurally."""
import collections
import glob
import os
import unittest

import yaml

from _helpers import ROOT, flatten


class RegisteredVariableTests(unittest.TestCase):
    def test_a_name_registered_twice_is_never_registered_by_a_conditional_task(self):
        offenders = []
        for path in sorted(glob.glob(os.path.join(ROOT, "roles", "*", "tasks", "*.yml"))):
            with open(path, encoding="utf-8") as fh:
                tasks = yaml.safe_load(fh) or []
            seen = collections.defaultdict(list)
            for task in flatten(tasks):
                if task.get("register"):
                    seen[task["register"]].append(task)
            for name, registrations in seen.items():
                if len(registrations) > 1:
                    for task in registrations:
                        if "when" in task:
                            offenders.append("%s: %s (%s)" % (os.path.relpath(path, ROOT), name, task.get("name", "?")))
        self.assertEqual([], offenders, "a skipped task would overwrite the earlier result of the same name")


if __name__ == "__main__":
    unittest.main()
