"""ansible-core refuses a condition that is not a string ("Conditional expressions must be strings"). YAML turns an unquoted condition that holds ': '
into a mapping, so the mistake only shows on a real run: the first real run of the tunnel playbook stopped this way. Every condition in every task file
and playbook must therefore be a string (or a plain true or false)."""
import glob
import os
import unittest

import yaml

from _helpers import ROOT, flatten

KEYS = ("when", "changed_when", "failed_when", "until")


def conditions():
    paths = glob.glob(os.path.join(ROOT, "roles", "*", "tasks", "*.yml")) + glob.glob(os.path.join(ROOT, "roles", "*", "handlers", "*.yml"))
    paths += glob.glob(os.path.join(ROOT, "playbooks", "*.yml"))
    for path in sorted(paths):
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or []
        tasks = []
        for item in data:
            tasks += list(flatten(item.get("tasks"))) if isinstance(item, dict) and "tasks" in item else list(flatten([item]))
        for task in tasks:
            where = f"{os.path.relpath(path, ROOT)}: '{task.get('name')}'"
            for key in KEYS:
                if key in task:
                    for value in task[key] if isinstance(task[key], list) else [task[key]]:
                        yield where, key, value
            if "ansible.builtin.assert" in task:
                that = task["ansible.builtin.assert"]["that"]
                for value in that if isinstance(that, list) else [that]:
                    yield where, "that", value


class ConditionTests(unittest.TestCase):
    def test_there_are_conditions_to_check(self):
        self.assertGreater(len(list(conditions())), 100)

    def test_every_condition_is_a_string(self):
        for where, key, value in conditions():
            self.assertIsInstance(value, (str, bool), f"{where}: a {key} condition was read by YAML as {type(value).__name__}; quote it")


if __name__ == "__main__":
    unittest.main()
