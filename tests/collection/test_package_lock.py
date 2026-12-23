"""A new server runs its own first-boot updates (unattended-upgrades) and holds the package lock for several minutes. The apt module waits only 60 s
by default and then fails the run, so every apt task in every role must wait longer. This fails when a task loses the wait or a new apt task is added
without it. The other classes check that the installed packages really do their work on every supported release: automatic updates, the activity samples
and the SSH jail of fail2ban."""
import configparser
import glob
import os
import re
import shlex
import subprocess
import tempfile
import unittest

import yaml

from _helpers import ROOT, environment, find_bash, flatten, posix, read_text, role_defaults, role_tasks, value_of

MINIMUM_WAIT = 600
BASH = find_bash()


def installed_files(role, folder, **values):
    """{file name: content} of what the role's copy and template tasks put into this folder with these variables."""
    context = dict(role_defaults(role), ansible_check_mode=False, **values)
    env = environment(context)
    env.tests["changed"] = lambda result: result["changed"]
    found = {}
    for task in flatten(role_tasks(role)):
        for module, source in (("ansible.builtin.copy", "files"), ("ansible.builtin.template", "templates")):
            dest = str(task.get(module, {}).get("dest", ""))
            if os.path.dirname(dest) != folder:
                continue
            when = task.get("when", "true")
            if all(env.compile_expression(str(w))(**context) for w in (when if isinstance(when, list) else [when])):
                text = read_text(os.path.join(ROOT, "roles", role, source, task[module]["src"]))
                found[os.path.basename(dest)] = environment(context, template_file=True).from_string(text).render(**context) if source == "templates" else text
    return found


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


class AutomaticUpdateTests(unittest.TestCase):
    OFF = 'APT::Periodic::Enable "0";\nAPT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n'

    def settings(self, **values):
        """The effective settings: APT reads the files of apt.conf.d in the order of their names and the last value wins."""
        files = dict({"20auto-upgrades": self.OFF}, **installed_files("base_packages", "/etc/apt/apt.conf.d", **values))
        effective = {}
        for name in sorted(files):
            self.assertRegex(name, r"^[A-Za-z0-9_-]+$", "APT ignores a file with another extension than .conf")
            effective.update(re.findall(r'^([A-Za-z:-]+) "([^"]*)";$', files[name], re.M))
        return effective

    def test_an_image_that_ships_them_off_gets_them_on(self):
        self.assertEqual(self.settings(), {"APT::Periodic::Enable": "1", "APT::Periodic::Update-Package-Lists": "1", "APT::Periodic::Unattended-Upgrade": "1"})

    def test_a_host_that_provides_them_another_way_is_left_alone(self):
        self.assertEqual(set(self.settings(base_packages_install=False).values()), {"0"})
        self.assertEqual(set(self.settings(base_packages_names=["fail2ban", "chrony"]).values()), {"0"})


@unittest.skipUnless(BASH, "bash is not available")
class ActivitySampleTests(unittest.TestCase):
    def sample(self, *folders):
        """Run the drop-in's own ExecStart on a file system where sa1 is in these folders."""
        starts = [l.split("=", 1)[1] for l in read_text(os.path.join(ROOT, "roles", "sysstat_tuning", "files", "collect-override.conf")).splitlines() if l.startswith("ExecStart=")]
        self.assertEqual(starts[0], "", "the first ExecStart clears the packaged one")
        with tempfile.TemporaryDirectory() as root:
            for folder in folders:
                path = os.path.join(root, folder.strip("/"), "sa1")
                os.makedirs(os.path.dirname(path))
                with open(path, "w", encoding="utf-8", newline="") as fh:
                    fh.write(f'#!/bin/sh\necho "{folder} $*"\n')
                os.chmod(path, 0o755)
            command = " ".join(shlex.quote(a.replace("/usr/", posix(root) + "/usr/")) for a in shlex.split(starts[-1]))
            done = subprocess.run([BASH, "-c", command], capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout.strip()

    def test_a_sample_is_taken_wherever_the_release_keeps_the_program(self):
        self.assertEqual(self.sample("/usr/libexec/sysstat"), (0, "/usr/libexec/sysstat 55 1"))
        self.assertEqual(self.sample("/usr/lib/sysstat"), (0, "/usr/lib/sysstat 55 1"))

    def test_a_missing_program_fails_the_service(self):
        self.assertNotEqual(self.sample()[0], 0)


class SshJailTests(unittest.TestCase):
    JAILS = "/etc/fail2ban/jail.d"

    def files(self, installs=True, **values):
        return installed_files("base_packages", self.JAILS, base_packages__installed={"changed": installs}, **values)

    def jail(self, defaults, files):
        """The effective SSH jail: fail2ban reads the files of jail.d in the order of their names and the last value wins."""
        jail = configparser.ConfigParser(interpolation=None)
        jail.read_string("[DEFAULT]\nbackend = auto\n")
        for _, text in sorted(dict(files, **{"defaults-debian.conf": defaults}).items()):
            jail.read_string(text)
        return jail["sshd"]

    def test_the_ssh_jail_reads_the_journal_on_every_release_with_and_without_the_tunnel(self):
        tunnel = installed_files("fail2ban_ignore", self.JAILS, secure_vps_tunnel_subnet="10.0.0.0/24", fail2ban_ignore__f2b={"stat": {"exists": True}})
        for defaults in ("[sshd]\nenabled = true\n", "[sshd]\nbackend = systemd\nenabled = true\n"):
            without = self.jail(defaults, self.files())
            self.assertEqual((without["backend"], without["enabled"]), ("systemd", "true"))
            both = self.jail(defaults, dict(self.files(), **tunnel))
            self.assertEqual((both["backend"], both["enabled"]), ("systemd", "true"))
            self.assertIn("10.0.0.0/24", both["ignoreip"])

    def test_the_jail_is_only_set_where_this_role_installs_fail2ban(self):
        self.assertEqual(self.files(base_packages_install=False), {})
        self.assertEqual(self.files(base_packages_names=["chrony"]), {})

    def test_a_preview_skips_it_only_while_fail2ban_is_not_installed(self):
        values = dict(role_defaults("base_packages"), ansible_check_mode=True)
        env = environment(values)
        env.tests["changed"] = lambda result: result["changed"]
        task = next(t for t in role_tasks("base_packages") if str(t.get("ansible.builtin.copy", {}).get("dest", "")).startswith(self.JAILS))
        for installs, runs in ((True, False), (False, True)):
            self.assertEqual(all(env.compile_expression(w)(**values, base_packages__installed={"changed": installs}) for w in task["when"]), runs)

    def test_a_changed_jail_restarts_fail2ban_and_is_written_before_the_service_is_started(self):
        tasks = role_tasks("base_packages")
        jail = next(i for i, t in enumerate(tasks) if str(t.get("ansible.builtin.copy", {}).get("dest", "")).startswith(self.JAILS))
        self.assertLess(jail, next(i for i, t in enumerate(tasks) if "ansible.builtin.systemd_service" in t))
        with open(os.path.join(ROOT, "roles", "base_packages", "handlers", "main.yml"), encoding="utf-8") as fh:
            handler = next(h for h in yaml.safe_load(fh) if h["name"] == tasks[jail]["notify"])
        self.assertEqual(handler["ansible.builtin.systemd_service"], {"name": "fail2ban", "state": "restarted"})

    def test_the_journal_library_is_installed_with_fail2ban_and_only_then(self):
        def packages(**values):
            name = next(t for t in role_tasks("base_packages") if "ansible.builtin.apt" in t)["ansible.builtin.apt"]["name"]
            context = dict(role_defaults("base_packages"), **values)
            return value_of(name, context)

        self.assertEqual(packages(), ["fail2ban", "chrony", "unattended-upgrades", "python3-systemd"])
        self.assertEqual(packages(base_packages_names=["chrony"]), ["chrony"])


if __name__ == "__main__":
    unittest.main()
