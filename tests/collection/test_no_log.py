"""Tasks that carry environment-specific values or secrets must not print them: no_log (tied to secure_vps_no_log, or always on for key material) and
no diffs of rendered files. The verifier withholds failure details when asked to. These checks fail when a task loses its protection or is renamed
without the list below being updated."""
import glob
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# (role, task name prefix) -> how it is protected: "no_log" (any no_log), "no_log_var" (tied to secure_vps_no_log) or "diff" (diff: false)
SENSITIVE = [
    ("accounts", "Admin key file", "no_log_var"), ("accounts", "Admin key file", "diff"),
    ("accounts", "Agent key file", "no_log_var"), ("accounts", "Agent key file", "diff"),
    ("ufw_baseline", "Current rules as commands", "no_log_var"), ("ufw_baseline", "Current status and default policies", "no_log_var"),
    ("ufw_baseline", "Add missing rules", "no_log_var"),
    ("wireguard_bootstrap", "Generate the server private key", "no_log"), ("wireguard_bootstrap", "Derive the public key", "no_log"),
    ("wireguard_bootstrap", "Write the configuration", "no_log"), ("wireguard_bootstrap", "Keep the public key", "no_log_var"),
    ("monitoring_agent", "Notification webhook URLs", "no_log"), ("monitoring_agent", "Heartbeat ping URL", "no_log"),
    ("monitoring_agent", "Security and digest configuration", "diff"),
    ("monitoring_netdata", "Main configuration", "diff"), ("monitoring_netdata", "Service override (", "diff"),
    ("fail2ban_ignore", "Never ban the admin tunnel network", "diff"),
    ("accounts", "The administrator key that will be in place", "no_log_var"), ("accounts", "Existing administrator key file", "no_log_var"),
    ("accounts", "The keys that will be installed", "no_log_var"),
    ("access_cutover", "Access cutover tool", "diff"), ("access_cutover", "Current firewall status", "no_log_var"),
    ("ufw_baseline", "Remove the obsolete managed rules", "no_log_var"), ("ufw_baseline", "Firewall status after the changes", "no_log_var"),
    ("preflight", "Effective SSH configuration", "no_log_var"),
    ("verify_baseline", "Verification settings", "no_log_var"), ("verify_baseline", "Verification settings", "diff"),
]


def walk(tasks):
    for task in tasks or []:
        yield task
        for key in ("block", "rescue", "always"):
            if key in task:
                yield from walk(task[key])


def tasks_of(role):
    with open(os.path.join(ROOT, "roles", role, "tasks", "main.yml"), encoding="utf-8") as fh:
        return list(walk(yaml.safe_load(fh)))


class SensitiveTaskTests(unittest.TestCase):
    def test_sensitive_tasks_are_protected(self):
        for role, prefix, how in SENSITIVE:
            matches = [t for t in tasks_of(role) if str(t.get("name", "")).startswith(prefix)]
            self.assertTrue(matches, f"{role}: no task named '{prefix}' (update the list if it was renamed)")
            for task in matches:
                if how == "no_log":
                    self.assertTrue(task.get("no_log") is True or "secure_vps_no_log" in str(task.get("no_log")), f"{role}: {prefix} lost no_log")
                elif how == "no_log_var":
                    self.assertIn("secure_vps_no_log", str(task.get("no_log")), f"{role}: {prefix} is not tied to secure_vps_no_log")
                else:
                    self.assertIs(task.get("diff"), False, f"{role}: {prefix} must not show a diff")

    def test_hidden_firewall_failures_still_produce_a_safe_diagnostic(self):
        tasks = tasks_of("ufw_baseline")
        add = next(t for t in tasks if t.get("name") == "Add missing rules")
        self.assertIs(add.get("failed_when"), False)
        check = next(t for t in tasks if t.get("name") == "Every rule was added")
        message = str(check["ansible.builtin.assert"]["fail_msg"])
        self.assertIn("firewall rule command(s) failed", message)
        for forbidden in ("item", "stdout", "stderr", "cmd", "secure_vps_tunnel", "port"):
            self.assertNotRegex(message.replace("Run 'ufw status verbose'", "").replace("carry ports", ""), r"\{\{[^}]*" + forbidden)  # only a count is interpolated

    def test_no_log_defaults_to_on_wherever_it_is_used(self):
        users = [r for r in sorted(os.listdir(os.path.join(ROOT, "roles"))) if "secure_vps_no_log" in open(os.path.join(ROOT, "roles", r, "tasks", "main.yml"), encoding="utf-8").read()]
        self.assertTrue(users)
        for role in users:
            with open(os.path.join(ROOT, "roles", role, "defaults", "main.yml"), encoding="utf-8") as fh:
                self.assertIs(yaml.safe_load(fh).get("secure_vps_no_log"), True, role)
            with open(os.path.join(ROOT, "roles", role, "meta", "argument_specs.yml"), encoding="utf-8") as fh:
                spec = yaml.safe_load(fh)["argument_specs"]["main"]["options"]["secure_vps_no_log"]
            self.assertIs(spec["default"], True)

    def test_playbooks_do_not_print_variables(self):
        for path in glob.glob(os.path.join(ROOT, "playbooks", "*.yml")):
            text = open(path, encoding="utf-8").read()
            self.assertNotIn("ansible.builtin.debug", text, os.path.basename(path))


def find_bash():
    """A real bash: on Windows the one that ships with Git, because 'bash' alone may be the WSL launcher."""
    if os.name == "nt":
        for candidate in ("C:/Program Files/Git/bin/bash.exe", "C:/Program Files (x86)/Git/bin/bash.exe"):
            if os.path.exists(candidate):
                return candidate
        return None
    return shutil.which("bash")


BASH = find_bash()


@unittest.skipUnless(BASH, "the verifier needs bash")
class VerifierRedactionTests(unittest.TestCase):
    SCRIPT = "roles/verify_baseline/files/verify-baseline.sh"

    def run_script(self, redact):
        with tempfile.TemporaryDirectory() as folder:
            fakes = os.path.join(folder, "fakes.sh").replace("\\", "/")
            with open(fakes, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("ssh() { return 255; }\nfind() { :; }\n")  # no login attempt on the machine that runs the tests, and no search of its disk
            env = dict(os.environ, BASH_ENV=fakes, VERIFY_REDACT=redact, VERIFY_ADMIN_USER="zebra-" + "admin-9", VERIFY_WG_PORT="40123", VERIFY_TUNNEL_PREFIX="198.51.100.")
            return subprocess.run([BASH, self.SCRIPT], capture_output=True, text=True, env=env, cwd=ROOT, timeout=300).stdout

    def test_failure_details_are_withheld_when_redacting(self):
        out = self.run_script("yes")
        self.assertIn("FAIL", out)  # a host that is not hardened fails many checks
        self.assertIn("(details withheld)", out)
        self.assertNotIn("zebra-" + "admin-9", out)
        self.assertNotIn("40123", out)
        self.assertNotRegex(out, r"expected '|got '|missing '")

    def test_details_are_shown_when_redaction_is_off(self):
        out = self.run_script("no")
        self.assertNotIn("(details withheld)", out)
        self.assertRegex(out, r"expected '|got '|missing '|missing\)")


if __name__ == "__main__":
    unittest.main()
