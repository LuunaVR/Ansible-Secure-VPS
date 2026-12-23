"""The first real install on a new server showed three gaps around the tunnel. The tunnel only came up during the baseline, so the device was set up
inside the 10-minute confirmation window. A rerun with a different tunnel network moved SSH and the firewall to the new network while the tunnel kept
the old one, and the administrator was locked out. And a preview on a new server printed red "fatal" lines for packages it does not install. These tests
cut the conditions out of the real roles and playbooks and evaluate them, so a change to a role is what is being tested."""
import os
import subprocess
import unittest

import yaml

from _helpers import ROOT, environment, find_bash, flatten, read_text, role_tasks, task_named

BASH = find_bash()

BASELINE_ROLES = ("base_packages", "auditd", "sysstat_tuning", "ufw_baseline", "wireguard_bootstrap")


def playbook(name):
    with open(os.path.join(ROOT, "playbooks", name + ".yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


class TunnelPlaybookTests(unittest.TestCase):
    def included(self):
        return [(t["ansible.builtin.include_role"]["name"], t["ansible.builtin.include_role"].get("tasks_from", "main"))
                for t in playbook("tunnel")[0]["tasks"] if "ansible.builtin.include_role" in t]

    def test_it_checks_the_inputs_then_creates_the_tunnel_then_opens_its_port(self):
        self.assertEqual(self.included(), [("luunavr.secure_vps.preflight", "main"), ("luunavr.secure_vps.wireguard_bootstrap", "main"),
                                           ("luunavr.secure_vps.ufw_baseline", "wireguard_port")])

    def test_it_touches_nothing_but_the_tunnel(self):
        roles = {name.rsplit(".", 1)[1] for name, _ in self.included()}
        self.assertEqual(roles, {"preflight", "wireguard_bootstrap", "ufw_baseline"})
        self.assertNotIn("roles", playbook("tunnel")[0], "a roles list would run whole roles; only the three includes above may run")

    def test_the_early_firewall_rule_is_exactly_the_one_the_baseline_owns(self):
        # Same command text, so the baseline finds it in `ufw show added`, keeps it and never adds a second one.
        port_task = task_named("ufw_baseline", "WireGuard port open", entry="wireguard_port")
        early = port_task["vars"]["ufw_baseline__wg_rule"]
        values = {"secure_vps_wireguard_port": 51820}
        early = environment(values).from_string(early).render(**values)
        rules = task_named("ufw_baseline", "Build the list of baseline rules")["ansible.builtin.set_fact"]["ufw_baseline__ufw_rules"]
        self.assertIn('"allow " ~ secure_vps_wireguard_port ~ "/udp comment \'secure-vps: wireguard\'"', rules)
        self.assertEqual(early, "allow 51820/udp comment 'secure-vps: wireguard'")

    def port_rule_runs(self, status, added):
        task = task_named("ufw_baseline", "WireGuard port open", entry="wireguard_port")
        values = {"secure_vps_wireguard_port": 51820, "ufw_baseline__wg_status": {"stdout": status}, "ufw_baseline__wg_added": {"stdout": added}}
        env = environment(values)
        values["ufw_baseline__wg_rule"] = env.from_string(task["vars"]["ufw_baseline__wg_rule"]).render(**values)
        return all(env.compile_expression(condition)(**values) for condition in task["when"])

    def test_the_port_is_opened_only_in_an_active_firewall_that_lacks_the_rule(self):
        # The first real run stopped here: an unquoted condition holding ': ' was read by YAML as a mapping, which ansible-core refuses.
        added = "Added user rules (see 'ufw status' for running firewall):\nufw allow 22/tcp\n"
        self.assertTrue(self.port_rule_runs("Status: active", added))
        self.assertFalse(self.port_rule_runs("Status: active", added + "ufw allow 51820/udp comment 'secure-vps: wireguard'\n"))
        self.assertFalse(self.port_rule_runs("Status: inactive", ""))

    def test_a_firewall_that_is_off_is_left_off(self):
        tasks = list(flatten(role_tasks("ufw_baseline", "wireguard_port")))
        self.assertFalse([t for t in tasks if "enable" in str(t.get("ansible.builtin.command", ""))])


class ExistingTunnelNetworkTests(unittest.TestCase):
    def condition(self):
        task = task_named("preflight", "The existing tunnel is on the configured tunnel network")
        return task["ansible.builtin.assert"]["that"]

    def holds(self, address_line, prefix):
        env = environment({})
        return env.compile_expression(self.condition())(preflight__wg_address={"stdout": address_line}, preflight__prefix=prefix)

    def test_the_same_network_passes(self):
        self.assertTrue(self.holds("Address = 10.0.0.1/24", "10.0.0"))
        self.assertTrue(self.holds("Address=10.0.0.1/24, 2001:db8::1/64", "10.0.0"))

    def test_a_different_network_stops_the_run(self):
        self.assertFalse(self.holds("Address = 10.0.0.1/24", "10.0.1"))
        self.assertFalse(self.holds("Address = 10.0.0.1/24", "0.0.0"), "the network must match from its first number")
        self.assertFalse(self.holds("Address = 10.0.0.12/24", "10.0.0"))
        self.assertFalse(self.holds("", "10.0.0"))

    def test_the_check_reads_only_the_address_line_and_runs_before_anything_changes(self):
        read = task_named("preflight", "Address of the existing tunnel")
        argv = read["ansible.builtin.command"]["argv"]
        self.assertEqual(argv[0], "grep")
        self.assertIn("Address", argv[2])
        self.assertIs(read["check_mode"], False, "a preview must stop too")
        self.assertEqual(playbook("baseline")[0]["roles"][0]["role"], "luunavr.secure_vps.preflight")
        self.assertIn("Nothing has been changed", task_named("preflight", "The existing tunnel is on the configured tunnel network")["ansible.builtin.assert"]["fail_msg"])


def handlers(role):
    path = os.path.join(ROOT, "roles", role, "handlers", "main.yml")
    return yaml.safe_load(read_text(path)) if os.path.exists(path) else []


class PreviewOnANewServerTests(unittest.TestCase):
    def test_no_baseline_task_hides_a_preview_error(self):
        for role in BASELINE_ROLES:
            for task in flatten(role_tasks(role)):
                self.assertNotIn("ansible_check_mode", str(task.get("ignore_errors", "")), f"{role}: '{task.get('name')}' still ignores errors in a preview")

    def test_the_tasks_that_need_a_package_skip_in_a_preview_that_would_install_it(self):
        expected = {
            "base_packages": ("Core protection services enabled and running", "base_packages__installed"),
            "auditd": ("Auditd enabled and running", "auditd__installed"),
            "sysstat_tuning": ("Collection timer enabled", "sysstat_tuning__installed"),
            "ufw_baseline": ("IPv6 rules are enforced too", "ufw_baseline__installed"),
            "wireguard_bootstrap": ("Interface enabled at boot and running", "wireguard_bootstrap__installed"),
        }
        env = environment({})
        for role, (name, registered) in expected.items():
            task = task_named(role, name)
            when = task["when"] if isinstance(task["when"], list) else [task["when"]]
            guard = next(w for w in when if registered in w)

            def runs(check_mode, installs):
                result = {"changed": installs}
                return env.compile_expression(guard.replace(" is changed", ".changed"))(ansible_check_mode=check_mode, **{registered: result})

            self.assertFalse(runs(True, True), f"{role}: '{name}' runs in a preview that would install its package")
            self.assertTrue(runs(True, False), f"{role}: '{name}' is skipped in a preview of a server that has the package")
            self.assertTrue(runs(False, True), f"{role}: '{name}' is skipped in a real run")
            apt = next(t for t in flatten(role_tasks(role)) if "ansible.builtin.apt" in t)
            self.assertEqual(apt.get("register"), registered, f"{role}: the apt task does not register {registered}")
            # A handler that touches the package's units is notified in a preview too, because its drop-in "would change".
            for handler in [h for h in handlers(role) if h.get("ansible.builtin.systemd_service", {}).get("state") == "restarted" and role == "sysstat_tuning"]:
                self.assertEqual(handler.get("when"), guard, handler["name"])


@unittest.skipUnless(BASH, "bash is not available")
class DhcpListenerTests(unittest.TestCase):
    def expected(self, sockets):
        """Run the verifier's own udp:68 line against a fake `ss` that lists these sockets, and return the allowed listeners it leaves."""
        script = read_text(os.path.join(ROOT, "roles", "verify_baseline", "files", "verify-baseline.sh"))
        line = next(l for l in script.splitlines() if l.startswith("ss -H -lunp 'sport = :68'"))
        program = 'ss() { printf "%s\\n" "$FAKE"; }\nALLOWED=" tcp:22"\n' + line + '\nprintf "%s" "$ALLOWED"'
        done = subprocess.run([BASH, "-c", program], env=dict(os.environ, FAKE=sockets), capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.split()

    def test_the_dhcp_clients_own_socket_is_expected(self):
        self.assertIn("udp:68", self.expected('UNCONN 0 0 203.0.113.10%eth0:68 0.0.0.0:* users:(("systemd-network",pid=500,fd=20))'))
        self.assertIn("udp:68", self.expected('UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:(("dhclient",pid=500,fd=6))'))

    def test_anything_else_on_udp_68_is_not(self):
        self.assertNotIn("udp:68", self.expected('UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:(("nc",pid=900,fd=3))'))
        self.assertNotIn("udp:68", self.expected(""))


@unittest.skipUnless(BASH, "bash is not available")
class VerifierTunnelPrefixTests(unittest.TestCase):
    """Run by hand, the verifier reads the tunnel network from the tunnel's configuration instead of assuming a fixed example network."""

    def prefix(self, conf, given=None):
        script = read_text(os.path.join(ROOT, "roles", "verify_baseline", "files", "verify-baseline.sh"))
        lines = [l for l in script.splitlines() if l.startswith("TPFX=")]
        self.assertEqual(len(lines), 2, "the two lines that set the tunnel prefix")
        env = {k: v for k, v in os.environ.items() if k != "VERIFY_TUNNEL_PREFIX"}
        if given is not None:
            env["VERIFY_TUNNEL_PREFIX"] = given
        program = 'TIF=wg0\nfake_conf() { printf "%s" "$CONF"; }\n' + "\n".join(lines).replace('"/etc/wireguard/$TIF.conf"', "<(fake_conf)") + '\nprintf "%s" "$TPFX"'
        done = subprocess.run([BASH, "-c", program], env=dict(env, CONF=conf), capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_the_prefix_comes_from_the_address_line(self):
        self.assertEqual(self.prefix("[Interface]\nPrivateKey = x\nAddress = 10.0.0.1/24\nListenPort = 51820\n"), "10.0.0.")
        self.assertEqual(self.prefix("[Interface]\n  Address=192.168.7.1/24\n"), "192.168.7.")  # privacy:allow inputs for the prefix check

    def test_the_playbooks_value_wins(self):
        self.assertEqual(self.prefix("Address = 10.0.0.1/24\n", given="192.168.7."), "192.168.7.")  # privacy:allow inputs for the prefix check

    def test_with_no_tunnel_it_matches_no_address(self):
        self.assertEqual(self.prefix(""), "none.")
        self.assertEqual(self.prefix("", given=""), "none.")
        self.assertEqual(self.prefix("[Peer]\nAllowedIPs = 10.0.0.2/32\n"), "none.")

    def test_there_is_no_fixed_example_network(self):
        script = read_text(os.path.join(ROOT, "roles", "verify_baseline", "files", "verify-baseline.sh"))
        self.assertNotIn("10.0.0.", script)


if __name__ == "__main__":
    unittest.main()
