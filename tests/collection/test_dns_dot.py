"""The encrypted DNS role writes into directories that a fresh Ubuntu image does not have, and its failure message must say which step failed
instead of blaming the name lookup for every failure."""
import unittest

from _helpers import flatten, role_tasks


class DnsDotTests(unittest.TestCase):
    def test_the_resolver_drop_in_directory_is_created_before_the_file_is_copied_into_it(self):
        tasks = list(flatten(role_tasks("dns_dot")))
        made = [i for i, t in enumerate(tasks) if t.get("ansible.builtin.file", {}).get("path") == "/etc/systemd/resolved.conf.d"]
        copied = [i for i, t in enumerate(tasks) if str(t.get("ansible.builtin.copy", {}).get("dest", "")).startswith("/etc/systemd/resolved.conf.d/")]
        self.assertTrue(made, "nothing creates /etc/systemd/resolved.conf.d (a fresh image does not have it)")
        self.assertTrue(copied)
        self.assertLess(made[0], copied[0])
        self.assertEqual(tasks[made[0]]["ansible.builtin.file"]["state"], "directory")

    def test_every_copy_has_its_directory_created_first(self):
        tasks = list(flatten(role_tasks("dns_dot")))
        for i, task in enumerate(tasks):
            copy = task.get("ansible.builtin.copy")
            if not copy:
                continue
            folder = str(copy["dest"]).rsplit("/", 1)[0]
            earlier = [str(t.get("ansible.builtin.file", {}).get("path", "")) for t in tasks[:i]]
            self.assertIn(folder, earlier, f"'{task.get('name')}' copies into {folder} but nothing creates it first")

    def test_the_failure_message_names_the_failed_step(self):
        tasks = list(flatten(role_tasks("dns_dot")))
        stop = next(t for t in tasks if str(t.get("name", "")).startswith("Stop, encrypted DNS"))
        self.assertIn("ansible_failed_task", str(stop["ansible.builtin.fail"]["msg"]))


if __name__ == "__main__":
    unittest.main()
