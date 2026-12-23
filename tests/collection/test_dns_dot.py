"""The encrypted DNS role writes into directories that a fresh Ubuntu image does not have, and its failure message must say which step failed
instead of blaming the name lookup for every failure. A name lookup through systemd-resolved says nothing about programs that read another resolver from
/etc/resolv.conf, so the role checks that file too."""
import os
import subprocess
import tempfile
import unittest

from _helpers import environment, find_bash, flatten, posix, role_tasks, task_named

BASH = find_bash()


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

    def test_a_change_that_an_interrupted_run_left_unapplied_is_applied_by_the_next_run(self):
        encrypted = next(t for t in role_tasks("dns_dot") if "rescue" in t)
        apply = next(t for t in encrypted["block"] if "ansible.builtin.shell" in t)
        same, changed = {"changed": False}, {"changed": True}
        used = "Global\n  Protocols: -LLMNR -mDNS +DNSOverTLS DNSSEC=yes/supported\n\nLink 2 (eth0)\n  Protocols: +DefaultRoute -DNSOverTLS\n"
        unused = "Global\n  Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n\nLink 2 (eth0)\n  Protocols: +DefaultRoute +DNSOverTLS\n"

        def runs(condition, **values):
            env = environment(values)
            env.tests["changed"] = lambda result: bool(result.get("changed"))
            return bool(env.compile_expression(condition)(**values))
        for files, status, wanted in ((same, used, False), (same, unused, True), (same, "", True), (changed, used, True)):
            self.assertIs(runs(apply["when"], dns_dot__global=files, dns_dot__link=same, dns_dot__running={"stdout": status}), wanted, (files, status))
        # What this run switched on is switched off again when names do not resolve, and only that.
        for task in [t for t in encrypted["rescue"] if "when" in t]:
            self.assertTrue(runs(task["when"], dns_dot__global=same, dns_dot__link=same, dns_dot__applied=changed), task["name"])
            self.assertFalse(runs(task["when"], dns_dot__global=same, dns_dot__link=same, dns_dot__applied=same), task["name"])
            self.assertFalse(runs(task["when"]), task["name"])


@unittest.skipUnless(BASH, "bash is not available")
class LocalResolverTests(unittest.TestCase):
    def check(self):
        """The task that reads /etc/resolv.conf. It has to be in the block whose failure is rolled back, after the change was applied."""
        encrypted = next(t for t in role_tasks("dns_dot") if "rescue" in t)
        found = [i for i, t in enumerate(encrypted["block"]) if "/etc/resolv.conf" in str(t.get("ansible.builtin.command", ""))]
        self.assertTrue(found, "nothing in the block reads /etc/resolv.conf")
        applied = next(i for i, t in enumerate(encrypted["block"]) if "ansible.builtin.shell" in t)
        self.assertGreater(found[0], applied)
        return encrypted["block"][found[0]]

    def passes(self, content):
        return self.run_awk(self.check(), content) == 0

    def test_the_early_check_finds_every_other_resolver_and_leaves_the_rest_to_the_later_one(self):
        early = task_named("preflight", "Does /etc/resolv.conf name another resolver")
        for content, code in (("nameserver 203.0.113.53\n", 1), ("nameserver 127.0.0.53\nnameserver 2001:db8::53\n", 1), ("nameserver 127.0.0.53\noptions edns0\n", 0),
                              ("nameserver 127.0.0.54\n", 0), ("# nameserver 203.0.113.53\n", 0), ("", 0)):
            self.assertEqual(self.run_awk(early, content), code, content)
        self.assertNotIn(self.run_awk(early, None), (0, 1), "a missing file")

    def run_awk(self, task, content):
        argv = task["ansible.builtin.command"]["argv"]
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "resolv.conf")
            if content is not None:
                with open(path, "w", encoding="utf-8", newline="") as fh:
                    fh.write(content)
            command = [posix(path) if a == "/etc/resolv.conf" else a for a in argv]
            done = subprocess.run([BASH, "-c", '"$@"; exit $?', "_", *command], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.stdout, "", "the check must not print an address")
        if content is not None:
            self.assertIn(done.returncode, (0, 1), done.stderr)  # anything else means that the check itself did not run
        return done.returncode

    def test_the_local_resolver_passes(self):
        self.assertTrue(self.passes("# comment\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"))
        self.assertTrue(self.passes("nameserver 127.0.0.54\n"))

    def test_any_other_resolver_fails(self):
        self.assertFalse(self.passes("nameserver 203.0.113.53\n"))
        self.assertFalse(self.passes("nameserver 127.0.0.53\nnameserver 203.0.113.53\n"), "a second resolver is used when the first is slow")
        self.assertFalse(self.passes("nameserver 2001:db8::53\n"))
        self.assertFalse(self.passes("# nameserver 127.0.0.53\n"))
        self.assertFalse(self.passes(None), "a missing file")

    def test_the_failure_message_names_the_cause(self):
        stop = next(t for t in flatten(role_tasks("dns_dot")) if "ansible.builtin.fail" in t)
        message = environment().from_string(stop["ansible.builtin.fail"]["msg"]).render(ansible_failed_task={"name": self.check()["name"]})
        self.assertIn('the step that failed was "Programs use the encrypted resolver (/etc/resolv.conf', message)
        self.assertIn("/run/systemd/resolve/stub-resolv.conf", message)

    def test_a_preview_does_not_judge_a_file_the_change_may_still_affect(self):
        self.assertFalse(environment().compile_expression(self.check()["when"])(ansible_check_mode=True))


if __name__ == "__main__":
    unittest.main()
