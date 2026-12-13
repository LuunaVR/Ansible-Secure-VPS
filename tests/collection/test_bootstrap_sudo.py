"""The narrow sudo rule that lets a new administrator (who has no password yet) run `secure-vps-access confirm` and `status`, and nothing else.

Without it a first run leaves an administrator who cannot use sudo at all once root login is off, and the operator is locked out of the confirm step."""
import unittest

from _helpers import environment, task_named

FACT = "Decide whether the bootstrap sudo rule is needed"
WRITE = "Until the access cutover is confirmed and a password exists"
REMOVE = "No bootstrap sudo rule once the access cutover is confirmed"


def needs_rule(marker_exists, passwd_stdout):
    expression = task_named("accounts", FACT)["ansible.builtin.set_fact"]["accounts__needs_bootstrap_sudo"]
    values = {"accounts__cutover_marker": {"stat": {"exists": marker_exists}}, "accounts__admin_password": {"stdout": passwd_stdout}}
    return environment(values).from_string(expression).render(**values).strip() == "True"


class BootstrapSudoRuleTests(unittest.TestCase):
    def test_a_new_administrator_without_a_password_gets_the_rule(self):
        self.assertTrue(needs_rule(False, "admin L 2026-12-13 0 99999 7 -1"))
        self.assertTrue(needs_rule(False, "admin NP 2026-12-13 0 99999 7 -1"))

    def test_a_preview_before_the_account_exists_plans_the_rule(self):
        self.assertTrue(needs_rule(False, ""))

    def test_no_rule_once_the_administrator_has_a_password(self):
        self.assertFalse(needs_rule(False, "admin P 2026-12-13 0 99999 7 -1"))

    def test_no_rule_once_the_cutover_is_confirmed(self):
        self.assertFalse(needs_rule(True, "admin L 2026-12-13 0 99999 7 -1"))

    def test_the_rule_allows_only_confirm_and_status_and_is_checked_by_visudo(self):
        copy = task_named("accounts", WRITE)["ansible.builtin.copy"]
        rules = [line for line in copy["content"].splitlines() if line and not line.startswith("#")]
        self.assertEqual(rules, ["{{ secure_vps_admin_user }} ALL=(root) NOPASSWD: /usr/local/sbin/secure-vps-access confirm, /usr/local/sbin/secure-vps-access status"])
        self.assertEqual(copy["dest"], "/etc/sudoers.d/secure-vps-bootstrap")
        self.assertEqual(copy["mode"], "0440")
        self.assertEqual(copy["validate"], "/usr/sbin/visudo -cf %s")

    def test_the_rule_is_written_and_removed_on_opposite_conditions(self):
        self.assertEqual(task_named("accounts", WRITE)["when"], "accounts__needs_bootstrap_sudo | bool")
        self.assertEqual(task_named("accounts", REMOVE)["when"], "not (accounts__needs_bootstrap_sudo | bool)")
        self.assertEqual(task_named("accounts", REMOVE)["ansible.builtin.file"]["state"], "absent")


if __name__ == "__main__":
    unittest.main()
