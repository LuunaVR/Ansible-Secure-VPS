"""The first real run on a socket-activated sshd failed in preflight: `sshd -T` stops with "Missing privilege separation directory: /run/sshd" until
the SSH service has served its first connection. Preflight therefore creates that directory before it asks sshd for its configuration."""
import unittest

from _helpers import flatten, role_tasks


class PreflightRuntimeTests(unittest.TestCase):
    def test_the_sshd_runtime_directory_is_created_before_sshd_is_asked_for_its_configuration(self):
        tasks = list(flatten(role_tasks("preflight")))
        names = [t.get("name", "") for t in tasks]
        directory = next(i for i, t in enumerate(tasks) if t.get("ansible.builtin.file", {}).get("path") == "/run/sshd")
        asks = next(i for i, n in enumerate(names) if n == "Effective SSH configuration")
        self.assertLess(directory, asks)
        self.assertIs(tasks[directory].get("check_mode"), False, "the dry run must be able to run sshd -T too")


if __name__ == "__main__":
    unittest.main()
