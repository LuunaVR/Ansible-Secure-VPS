"""What a whole run of the firewall role leaves in place. The role's own tasks are run in the order of the file against a small model of UFW, so a rename, a
removal, a changed exposure or a run that stops halfway is tested as a run and not as a single expression."""
import functools
import re
import unittest

from _helpers import environment, role_tasks, task_named

WIREGUARD = "allow 51820/udp comment 'secure-vps: wireguard'"
TUNNEL_SSH = "allow in on wg0 to any port 22 proto tcp comment 'secure-vps: ssh via tunnel'"
TEMPORARY_SSH = "allow 22/tcp comment 'secure-vps: transitional ssh'"


@functools.lru_cache(maxsize=None)
def task(prefix):
    return task_named("ufw_baseline", prefix)


@functools.lru_cache(maxsize=None)
def tasks():
    return role_tasks("ufw_baseline")


@functools.lru_cache(maxsize=None)
def ufw_environment():
    env = environment()
    env.filters["zip"] = zip  # an Ansible filter that Jinja does not have
    env.tests["changed"] = lambda result: result.get("changed", False)
    return env


def value(expression, context):
    text = str(expression).strip()
    if text.startswith("{{"):
        text = text[2:-2].strip()
    return ufw_environment().compile_expression(text, undefined_to_none=False)(**context)


class Ufw:
    """The part of UFW the role relies on (0.36): there is one rule per text, adding it again with another action or comment updates it in place, and a delete
    without a comment removes the rule whatever its comment is, but not one with another action. `status_lines` are rules that others added, as the status
    shows them; `failing` commands end with an error, and `unsupported` ones are accepted without being stored. `present` is false where UFW is not installed."""

    def __init__(self, *rules, active=True, incoming="deny", status_lines=(), failing="", unsupported="", present=True):
        self.rules = [self.parse(rule) for rule in rules]
        self.active, self.incoming, self.status_lines = active, incoming, list(status_lines)
        self.failing, self.unsupported, self.present = failing, unsupported, present
        self.changes = []  # the commands that changed something, in order

    @staticmethod
    def parse(command):
        return re.match(r"(allow|limit) (.*?)(?: comment '(.*)')?$", command).groups()

    def run(self, command):
        """(exit code, output) of `ufw <command>`"""
        if not self.present:
            return 2, ""
        if command == "show added":
            return 0, "\n".join(self.added())
        if command == "status verbose":
            return 0, self.status()
        self.changes.append(command)
        if self.failing and command.startswith(self.failing):
            return 1, ""
        if command == "--force enable":
            self.active = True
        elif command.startswith("default "):
            _, policy, direction = command.split()
            if direction == "incoming":
                self.incoming = policy
        elif command.startswith("--force delete "):
            action, text, _ = self.parse(command[len("--force delete "):])
            self.rules = [r for r in self.rules if r[:2] != (action, text)]
        elif not (self.unsupported and command.startswith(self.unsupported)):
            new, texts = self.parse(command), [r[1] for r in self.rules]
            if new[1] in texts:
                self.rules[texts.index(new[1])] = new
            else:
                self.rules.append(new)
        return 0, ""

    def added(self):
        return ["ufw " + action + " " + text + (f" comment '{comment}'" if comment else "") for action, text, comment in self.rules]

    def status(self):
        if not self.active:
            return "Status: inactive"
        lines = ["Status: active", f"Default: {self.incoming} (incoming), allow (outgoing), disabled (routed)", ""]
        for action, text, comment in self.rules:
            tunnel = re.match(r"in on (\S+) to any port (\d+) proto (\w+)$", text)
            target = f"{tunnel[2]}/{tunnel[3]} on {tunnel[1]}" if tunnel else text
            lines.append(f"{target:<26} {action.upper()} IN    Anywhere" + (f"                   # {comment}" if comment else ""))
        return "\n".join(lines + self.status_lines)

    def texts(self):
        return [f"{action} {text}" for action, text, _ in self.rules]

    def lets_in_new_ssh_sessions(self):
        return not self.active or self.incoming == "allow" or any(text in ("allow 22/tcp", "limit 22/tcp") for text in self.texts())


def run_role(ufw, services=(), confirmed=True, tunnel=True, preview=False):
    """One run of the role's tasks in the order of the file. Returns the name of the check that stopped the run, or None when it got to the end."""
    context = {"secure_vps_wireguard_manage": tunnel, "secure_vps_wireguard_port": 51820, "secure_vps_tunnel_iface": "wg0", "secure_vps_netdata_enabled": False,
               "secure_vps_services": list(services), "ansible_check_mode": preview, "ufw_baseline__installed": {"changed": not ufw.present},
               "ufw_baseline__access_marker": {"stat": {"exists": confirmed}}}
    for current in tasks():
        conditions = current.get("when", [])
        conditions = conditions if isinstance(conditions, list) else [conditions]
        results = []
        for item in value(current["loop"], context) if "loop" in current else [None]:
            local = dict(context, item=item)
            local.update({name: value(expression, local) for name, expression in current.get("vars", {}).items()})
            command = current.get("ansible.builtin.command")
            if not all(value(c, local) for c in conditions) or (command and preview and current.get("check_mode") is not False):
                results.append({"skipped": True})
            elif command:
                rc, out = ufw.run(ufw_environment().from_string(command).render(**local)[len("ufw "):])
                results.append({"rc": rc, "stdout": out, "stdout_lines": out.splitlines()})
                judged = current.get("failed_when", rc != 0)
                if value(judged, dict(local, **{current["register"]: results[-1]})) if isinstance(judged, str) else judged:
                    return current["name"]
            elif "ansible.builtin.set_fact" in current:
                context.update({name: value(expression, local) for name, expression in current["ansible.builtin.set_fact"].items()})
            elif "ansible.builtin.assert" in current:
                that = current["ansible.builtin.assert"]["that"]
                if not all(value(c, local) for c in (that if isinstance(that, list) else [that])):
                    return current["name"]
        if "register" in current and "ansible.builtin.command" in current:
            context[current["register"]] = {"results": results} if "loop" in current else results[0]
    return None


class ServiceChangeTests(unittest.TestCase):
    WEB = {"id": "web", "port": 443, "exposure": "public"}

    def setUp(self):
        self.ufw = Ufw(WIREGUARD, TUNNEL_SSH, "allow 443/tcp comment 'secure-vps: web'", "allow 9090/tcp")

    def test_a_renamed_service_stays_open_and_the_run_succeeds(self):
        renamed = [dict(self.WEB, id="shop")]
        self.assertIsNone(run_role(self.ufw, renamed))
        self.assertIn("ufw allow 443/tcp comment 'secure-vps: shop'", self.ufw.added())
        self.ufw.changes.clear()
        self.assertIsNone(run_role(self.ufw, renamed))
        self.assertEqual(self.ufw.changes, [], "the next run must change nothing")

    def test_a_renamed_tunnel_only_service_stays_open(self):
        ufw = Ufw(WIREGUARD, TUNNEL_SSH, "allow in on wg0 to any port 5432 proto tcp comment 'secure-vps: db via tunnel'")
        self.assertIsNone(run_role(ufw, [{"id": "database", "port": 5432}]))
        self.assertIn("allow in on wg0 to any port 5432 proto tcp", ufw.texts())

    def test_a_removed_service_is_closed_and_other_peoples_rules_stay(self):
        self.assertIsNone(run_role(self.ufw))
        self.assertNotIn("allow 443/tcp", self.ufw.texts())
        self.assertIn("allow 9090/tcp", self.ufw.texts())

    def test_a_service_that_becomes_tunnel_only_loses_its_public_rule(self):
        run_role(self.ufw, [dict(self.WEB, exposure="tunnel-only")])
        self.assertNotIn("allow 443/tcp", self.ufw.texts())
        self.assertIn("allow in on wg0 to any port 443 proto tcp", self.ufw.texts())

    def test_a_port_that_only_starts_like_a_wanted_one_is_still_obsolete(self):
        ufw = Ufw(WIREGUARD, TUNNEL_SSH, "allow 44/tcp comment 'secure-vps: old'", "allow 443/tcp comment 'secure-vps: web'")
        run_role(ufw, [self.WEB])
        self.assertNotIn("allow 44/tcp", ufw.texts())
        self.assertIn("allow 443/tcp", ufw.texts())

    def test_turning_the_tunnel_off_leaves_the_rate_limited_ssh_rule(self):
        ufw = Ufw(WIREGUARD, TUNNEL_SSH, TEMPORARY_SSH)
        self.assertIsNone(run_role(ufw, tunnel=False))
        self.assertEqual(ufw.texts(), ["limit 22/tcp"])

    def test_the_temporary_ssh_rule_goes_after_the_confirmation(self):
        ufw = Ufw(WIREGUARD, TUNNEL_SSH, TEMPORARY_SSH)
        run_role(ufw)
        self.assertNotIn("allow 22/tcp", ufw.texts())


class DuplicateServiceTests(unittest.TestCase):
    def accepted(self, *services):
        that = task("No two declared services share")["ansible.builtin.assert"]["that"]
        return value(that, {"secure_vps_services": list(services)})

    def test_two_entries_for_the_same_rule_are_refused(self):
        self.assertFalse(self.accepted({"id": "web", "port": 443, "exposure": "public"}, {"id": "api", "port": 443, "protocol": "tcp", "exposure": "public"}))
        self.assertFalse(self.accepted({"id": "db", "port": 5432}, {"id": "db2", "port": "5432", "exposure": "tunnel-only"}), "the defaults count too")

    def test_entries_that_differ_are_accepted(self):
        self.assertTrue(self.accepted())
        self.assertTrue(self.accepted({"id": "web", "port": 443, "exposure": "public"}, {"id": "quic", "port": 443, "protocol": "udp", "exposure": "public"},
                                      {"id": "admin", "port": 443}, {"id": "alt", "port": 8443, "exposure": "public"}))


class PublicSshBeforeTests(unittest.TestCase):
    def temporary_rule(self, *status_lines, **firewall):
        ufw = Ufw(status_lines=status_lines, **firewall)
        self.assertIsNone(run_role(ufw, confirmed=False))
        return "allow 22/tcp" in ufw.texts()

    def test_ssh_that_was_public_keeps_working_until_the_confirmation(self):
        self.assertTrue(self.temporary_rule("22/tcp                     ALLOW IN    Anywhere"))
        self.assertTrue(self.temporary_rule("22                         LIMIT IN    Anywhere"))
        self.assertTrue(self.temporary_rule("22/tcp (v6)                ALLOW IN    Anywhere (v6)"))
        self.assertTrue(self.temporary_rule("22/tcp (OpenSSH)           ALLOW IN    Anywhere"), "added with `ufw allow OpenSSH`")
        self.assertTrue(self.temporary_rule("22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)"))
        self.assertTrue(self.temporary_rule(active=False))

    def test_an_active_firewall_that_lets_everything_in_had_ssh_open_without_a_rule(self):
        self.assertTrue(self.temporary_rule(incoming="allow"))
        self.assertTrue(self.temporary_rule("22/tcp (v6)                DENY IN     Anywhere (v6)", incoming="allow"), "IPv4 was still open")
        self.assertFalse(self.temporary_rule("22/tcp                     DENY IN     Anywhere", incoming="allow"), "a rule closed it to everyone")
        self.assertFalse(self.temporary_rule())
        self.assertFalse(self.temporary_rule(incoming="reject"))

    def test_ssh_limited_to_one_address_is_not_opened_to_everyone(self):
        self.assertFalse(self.temporary_rule("22/tcp                     ALLOW IN    203.0.113.5"))
        self.assertFalse(self.temporary_rule("22                         LIMIT IN    203.0.113.0/24"))
        self.assertFalse(self.temporary_rule("22/tcp                     ALLOW IN    2001:db8::5"))


class InterruptedRunTests(unittest.TestCase):
    """A run may stop at any rule. Until every wanted rule is seen in the listing it must only add, so new SSH sessions still get in the way they did."""

    def assert_only_added(self, ufw):
        self.assertFalse([c for c in ufw.changes if c.startswith(("default ", "--force "))], "access was taken away before the wanted rules were in place")
        self.assertTrue(ufw.lets_in_new_ssh_sessions())

    def test_a_failed_rule_on_a_firewall_that_is_open_by_default_leaves_ssh_open(self):
        for failing in (WIREGUARD, TUNNEL_SSH, TEMPORARY_SSH, "allow 443/tcp"):
            with self.subTest(failing=failing):
                ufw = Ufw(incoming="allow", failing=failing)
                self.assertEqual(run_role(ufw, [{"id": "web", "port": 443, "exposure": "public"}], confirmed=False), "Every rule was added")
                self.assert_only_added(ufw)

    def test_a_rule_that_is_accepted_but_not_stored_takes_nothing_away(self):
        for before, ufw in (("open by default", Ufw(incoming="allow", unsupported="limit")),
                            ("the tunnel's rules", Ufw(WIREGUARD, TUNNEL_SSH, TEMPORARY_SSH, unsupported="limit"))):
            with self.subTest(before=before):
                self.assertEqual(run_role(ufw, confirmed=False, tunnel=False), "Every wanted rule is really in place")
                self.assert_only_added(ufw)

    def test_the_run_after_an_interrupted_one_finishes_the_work(self):
        ufw = Ufw(incoming="allow", failing=TUNNEL_SSH)
        run_role(ufw, confirmed=False)
        ufw.failing = ""
        self.assertIsNone(run_role(ufw, confirmed=False))
        self.assertEqual(ufw.incoming, "deny")
        self.assertEqual(sorted(ufw.texts()), ["allow 22/tcp", "allow 51820/udp", "allow in on wg0 to any port 22 proto tcp"])

    def test_the_order_of_the_tasks(self):
        names = [t["name"] for t in tasks()]
        proven, incoming, outgoing, removed, enabled = (names.index(task(prefix)["name"]) for prefix in (
            "Every wanted rule is really in place", "Default policy for incoming", "Default policy for outgoing", "Remove the obsolete managed rules", "Enable ufw"))
        self.assertLess(proven, min(incoming, outgoing, removed))
        self.assertGreater(enabled, max(incoming, outgoing, removed))


class FreshHostTests(unittest.TestCase):
    def test_a_firewall_that_is_off_is_switched_on_last_with_every_rule_in_place(self):
        ufw = Ufw(active=False, incoming="allow")
        self.assertIsNone(run_role(ufw, confirmed=False))
        self.assertEqual(ufw.changes, [WIREGUARD, TUNNEL_SSH, TEMPORARY_SSH, "default deny incoming", "default allow outgoing", "--force enable"])
        self.assertTrue(ufw.active)
        ufw.changes.clear()
        self.assertIsNone(run_role(ufw, confirmed=False))
        self.assertEqual(ufw.changes, [], "the next run must change nothing")

    def test_a_preview_changes_nothing_and_does_not_fail(self):
        for ufw in (Ufw(active=False), Ufw(incoming="allow"), Ufw(WIREGUARD, TUNNEL_SSH, TEMPORARY_SSH)):
            self.assertIsNone(run_role(ufw, [{"id": "web", "port": 443, "exposure": "public"}], preview=True))
            self.assertEqual(ufw.changes, [])

    def test_a_preview_works_before_ufw_is_installed_and_a_real_run_without_it_stops(self):
        self.assertIsNone(run_role(Ufw(active=False, present=False), preview=True))
        self.assertEqual(run_role(Ufw(active=False, present=False)), "Current rules as commands")


class UnmanagedRuleReportTests(unittest.TestCase):
    def reported(self, *lines):
        report = task("Rules this collection does not own")
        context = {"ufw_baseline__final": {"stdout_lines": list(lines)}, "secure_vps_tunnel_iface": "wg0"}
        context["ufw_baseline__unmanaged"] = value(report["vars"]["ufw_baseline__unmanaged"], context)
        return context["ufw_baseline__unmanaged"] if value(report["when"], context) else []

    def test_a_limit_rule_from_anywhere_is_reported_like_an_allow_rule(self):
        for line in ("22/tcp (OpenSSH)           LIMIT IN    Anywhere", "22/tcp (OpenSSH (v6))      LIMIT IN    Anywhere (v6)", "8080/tcp                   ALLOW IN    Anywhere",
                     "Anywhere                   ALLOW IN    53/udp", "9000/tcp                   ALLOW IN    Anywhere                   # reached on wg0 only"):
            self.assertEqual(self.reported(line), [line])

    def test_the_collections_own_rules_and_rules_that_are_not_public_are_not_reported(self):
        self.assertEqual(self.reported("22/tcp                     LIMIT IN    Anywhere                   # secure-vps: ssh rate limited",
                                       "51820/udp                  ALLOW IN    Anywhere                   # secure-vps: wireguard",
                                       "22/tcp on wg0              ALLOW IN    Anywhere                   # secure-vps: ssh via tunnel",
                                       "9000/tcp on wg0            LIMIT IN    Anywhere",
                                       "22/tcp                     ALLOW IN    203.0.113.5",
                                       "5432/tcp (v6)              ALLOW IN    2001:db8::/32              # office",
                                       "25/tcp                     DENY IN     Anywhere"), [])


if __name__ == "__main__":
    unittest.main()
