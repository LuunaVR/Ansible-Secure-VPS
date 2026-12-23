"""Safety rules of the baseline, tested by evaluating the roles' own expressions: what the preflight refuses before anything changes, how the administrator key
is chosen, that the agent account is strictly opt-in, how the firewall tells its own rules from other people's, and the order of the playbook."""
import base64
import copy
import os
import re
import unittest

import yaml

from _helpers import ROOT, environment, flatten, read_text, role_defaults, role_tasks, task_named, value_of

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "x" * 40 + " admin-key"
PEER = {"name": "admin laptop", "public_key": "A" * 43 + "=", "address": "10.0.0.2/32"}
# Test values for the range checks: other private ranges, and addresses that are not private. They are not real values.
OTHER_PRIVATE_NET, OTHER_PRIVATE_PEER = "172.20.1.0/24", "172.20.1.9/32"  # privacy:allow
FOREIGN_PEER = "192.168.5.2/32"  # privacy:allow
NOT_PRIVATE_NETS = ("8.8.8.0/24", "172.32.0.0/24")  # privacy:allow


def evaluate(value, context):
    """The value of a task variable: a '{{ ... }}' string is evaluated with these variables, anything else is returned as it is."""
    if isinstance(value, str) and value.strip().startswith("{{"):
        return value_of(value, context)
    return value


def truthy(when, context):
    conditions = when if isinstance(when, list) else [when]
    env = environment(context)
    return all(env.compile_expression(str(c))(**context) for c in conditions)


def listing(text):
    """What a registered command result looks like to the tasks that read it."""
    return {"stdout": text, "stdout_lines": text.splitlines()}


def run_preflight(**overrides):
    """Every (task, expression) of the preflight role's checks that fails for these variables, in the order the role runs them."""
    context = dict(role_defaults("preflight"))
    facts = {"os_family": "Debian", "service_mgr": "systemd", "all_ipv4_addresses": ["203.0.113.5"], "interfaces": ["eth0", "lo"]}
    facts.update(overrides.pop("ansible_facts", {}))
    context.update(secure_vps_tunnel_subnet="10.0.0.0/24", wireguard_bootstrap_peers=[dict(PEER)], ansible_facts=facts,
                   preflight__sshd={"stat": {"exists": True}}, preflight__sshd_config={"stdout": "port 22\npermitrootlogin no\n"},
                   preflight__ssh_socket=listing("ActiveState=inactive"), preflight__ssh_service=listing("MainPID=700"),
                   preflight__listeners=listing('LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=700,fd=3))'), preflight__key_from={"rc": 0},
                   preflight__wg_conf={"stat": {"exists": False, "path": "/etc/wireguard/wg0.conf"}}, preflight__wg_address={"stdout": ""},
                   preflight__wg_settings=listing(""), preflight__resolved={"status": {"ActiveState": "active"}}, preflight__other_resolver={"rc": 0}, preflight__resolv_conf={"stat": {}})
    context.update(overrides)
    problems = []

    def walk(tasks):
        for task in tasks:
            if "when" in task and not truthy(task["when"], context):
                continue
            if "block" in task:
                walk(task["block"])
            elif "ansible.builtin.set_fact" in task:
                for name, value in task["ansible.builtin.set_fact"].items():
                    context[name] = evaluate(value, context)
            elif "ansible.builtin.assert" in task:
                items = evaluate(task["loop"], context) if "loop" in task else [None]
                for item in items:
                    local = dict(context, **({"item": item} if item is not None else {}))
                    local.update({k: environment(local).from_string(v).render(**local) for k, v in task.get("vars", {}).items()})
                    that = task["ansible.builtin.assert"]["that"]
                    for expr in [that] if isinstance(that, str) else that:
                        if not environment(local).compile_expression(str(expr))(**local):
                            problems.append((task["name"], str(expr)))

    walk(role_tasks("preflight"))
    return problems


class PreflightTests(unittest.TestCase):
    EXISTING = {"stat": {"exists": True, "path": "/etc/wireguard/wg0.conf"}}

    def assertRefused(self, name_part, **overrides):
        problems = run_preflight(**overrides)
        self.assertTrue(any(name_part in name for name, _ in problems), f"expected a refusal mentioning '{name_part}', got {problems}")

    def test_a_valid_configuration_passes_every_check(self):
        self.assertEqual(run_preflight(), [])
        self.assertEqual(run_preflight(secure_vps_tunnel_subnet=OTHER_PRIVATE_NET, wireguard_bootstrap_peers=[dict(PEER, address=OTHER_PRIVATE_PEER)]), [])
        self.assertEqual(run_preflight(accounts_key_from="10.0.0.2,10.0.0.3"), [])
        self.assertEqual(run_preflight(secure_vps_wireguard_manage=False, secure_vps_tunnel_subnet="", wireguard_bootstrap_peers=[]), [])

    def test_an_existing_tunnel_must_be_on_the_configured_network(self):
        # A rerun with another network would move SSH and the firewall while the tunnel (never rewritten) keeps the old one: a lockout.
        existing = self.EXISTING
        self.assertEqual(run_preflight(preflight__wg_conf=existing, preflight__wg_address={"stdout": "Address = 10.0.0.1/24"}), [])
        self.assertRefused("existing tunnel", preflight__wg_conf=existing, preflight__wg_address={"stdout": "Address = " + OTHER_PRIVATE_NET.replace(".0/24", ".1/24")})
        self.assertRefused("existing tunnel", secure_vps_tunnel_subnet=OTHER_PRIVATE_NET, wireguard_bootstrap_peers=[dict(PEER, address=OTHER_PRIVATE_PEER)],
                           preflight__wg_conf=existing, preflight__wg_address={"stdout": "Address = 10.0.0.1/24"})

    def test_an_existing_tunnel_must_listen_on_the_configured_port(self):
        # The firewall would open the new port and close the one the tunnel uses, and SSH is reachable only through that tunnel.
        def tunnel(settings, **more):
            return run_preflight(preflight__wg_conf=self.EXISTING, preflight__wg_address={"stdout": "Address = 10.0.0.1/24"}, preflight__wg_settings=listing(settings), **more)
        for line in ("ListenPort = 51820", "ListenPort=51820", " listenport = 51820  # the default"):
            self.assertEqual(tunnel(line + "\nAllowedIPs = 10.0.0.2/32"), [], line)
        self.assertEqual(tunnel("ListenPort = 40000", secure_vps_wireguard_port=40000), [])
        self.assertEqual(tunnel("AllowedIPs = 10.0.0.2/32"), [], "a tunnel without a fixed port cannot be compared")
        for line in ("ListenPort = 40000", "ListenPort = 5182", "ListenPort = 518200"):
            self.assertEqual([name for name, _ in tunnel(line)], ["The existing tunnel listens on the configured port"], line)

    def test_a_new_tunnel_needs_a_peer_and_an_existing_one_does_not(self):
        self.assertRefused("at least one peer", wireguard_bootstrap_peers=[])
        self.assertEqual(run_preflight(wireguard_bootstrap_peers=[], preflight__wg_conf=self.EXISTING, preflight__wg_address={"stdout": "Address = 10.0.0.1/24"}), [])

    def test_the_declared_services_are_checked_before_anything_changes(self):
        web, database = {"id": "web", "protocol": "tcp", "port": 443, "exposure": "public"}, {"id": "db", "port": 5432}
        self.assertEqual(run_preflight(secure_vps_services=[web, database, dict(web, id="quic", protocol="udp"), dict(web, id="inside", exposure="tunnel-only")]), [])
        for bad in ({"port": 80}, {"id": "Web", "port": 80}, {"id": "web"}, dict(web, port=0), dict(web, port=70000), dict(web, protocol="sctp"), dict(web, exposure="open"),
                    {"id": "ssh2", "port": 22, "exposure": "public"}):
            self.assertTrue(any("declared services are valid" in name for name, _ in run_preflight(secure_vps_services=[bad] if "port" in bad else [dict(bad, port=None)])), bad)
        self.assertRefused("declared services are valid", secure_vps_services=[database], secure_vps_wireguard_manage=False)
        self.assertRefused("declared twice", secure_vps_services=[web, dict(web, id="web2")])
        self.assertRefused("declared twice", secure_vps_services=[database, {"id": "db2", "port": 5432, "protocol": "tcp", "exposure": "tunnel-only"}])

    def test_a_service_cannot_open_a_port_the_baseline_opens_itself(self):
        vpn, dashboard = {"id": "vpn", "protocol": "udp", "port": 51820, "exposure": "public"}, {"id": "dash", "port": 19999}
        self.assertRefused("the baseline makes itself", secure_vps_services=[vpn])
        self.assertRefused("the baseline makes itself", secure_vps_services=[dashboard], secure_vps_netdata_enabled=True)
        self.assertRefused("the baseline makes itself", secure_vps_services=[dict(vpn, port=40000)], secure_vps_wireguard_port=40000)
        for allowed in ({"secure_vps_services": [dashboard]}, {"secure_vps_services": [dict(vpn, protocol="tcp")]}, {"secure_vps_services": [vpn], "secure_vps_wireguard_port": 40000},
                        {"secure_vps_services": [vpn], "secure_vps_wireguard_manage": False}, {"secure_vps_services": [dict(vpn, id="wireguard")]},
                        {"secure_vps_services": [dict(dashboard, exposure="local")], "secure_vps_netdata_enabled": True}):
            self.assertEqual(run_preflight(**allowed), [], allowed)

    def test_the_services_rules_are_the_ones_of_the_firewall_role(self):
        ours = task_named("preflight", "The declared services are valid")["ansible.builtin.assert"]["that"]
        theirs = task_named("ufw_baseline", "Validate the declared services")["ansible.builtin.assert"]["that"]
        self.assertEqual([rule.replace("item.port | default(0) | int", "item.port | int") for rule in ours], theirs)

    def test_the_tunnel_network_must_be_a_private_slash_24_network_address(self):
        for bad in ("10.0.0.0/16", "10.0.0.5/24", *NOT_PRIVATE_NETS, "256.0.0.0/24", "not a network", ""):
            self.assertRefused("tunnel network", secure_vps_tunnel_subnet=bad, wireguard_bootstrap_peers=[])

    def test_without_a_tunnel_the_network_and_peers_are_not_checked(self):
        self.assertEqual(run_preflight(secure_vps_wireguard_manage=False, secure_vps_tunnel_subnet="garbage", wireguard_bootstrap_peers=[{"name": "x"}]), [])

    def test_port_and_interface_names_are_checked(self):
        for port in (22, 0, 70000, "abc"):
            self.assertRefused("interface name and WireGuard port", secure_vps_wireguard_port=port)
        for iface in ("WG0", "wg 0", "0wg", "a" * 16, ""):
            self.assertRefused("interface name and WireGuard port", secure_vps_tunnel_iface=iface)

    def test_peers_must_be_well_formed_and_unique(self):
        for peer in (dict(PEER, address=FOREIGN_PEER), dict(PEER, address="10.0.0.2/24"), dict(PEER, address="10.0.0.1/32"),
                     dict(PEER, address="10.0.0.255/32"), dict(PEER, public_key="short"), dict(PEER, name="bad\nname"), dict(PEER, name="")):
            self.assertRefused("peer", wireguard_bootstrap_peers=[peer])
        self.assertRefused("unique", wireguard_bootstrap_peers=[PEER, dict(PEER, name="second")])
        self.assertRefused("unique", wireguard_bootstrap_peers=[PEER, dict(PEER, address="10.0.0.3/32")])

    def test_another_interface_in_the_tunnel_network_is_a_clash_but_the_servers_own_address_is_not(self):
        self.assertRefused("already uses", ansible_facts={"all_ipv4_addresses": ["10.0.0.7"], "interfaces": ["eth0"]})
        self.assertEqual(run_preflight(ansible_facts={"all_ipv4_addresses": ["203.0.113.5", "10.0.0.1"], "interfaces": ["eth0"]}), [])

    def test_names_must_be_plain_and_distinct(self):
        for name in ("root", "Admin", "a b", "x" * 32, "1abc", ""):
            self.assertRefused("plain lowercase", secure_vps_admin_user=name)
        self.assertRefused("share names", accounts_agent_enabled=True, accounts_agent_user="admin")
        self.assertRefused("share names", secure_vps_su_group="ssh-users")
        self.assertEqual(run_preflight(accounts_agent_user="BAD NAME"), [])  # an automation account that is off is not checked

    def test_the_key_restriction_cannot_break_the_key_line(self):
        for bad in ('10.0.0.2" command="x', "10.0.0.2 ", "a;b", "$(x)"):
            self.assertRefused("address characters", accounts_key_from=bad)

    def test_a_key_restriction_that_would_lock_out_is_refused(self):
        # The exit codes come from the check itself, which test_access_states.py runs for real.
        self.assertRefused("one that sshd accepts", accounts_key_from="10.0.0.2/24", preflight__key_from={"rc": 3})
        self.assertRefused("at least one tunnel peer", accounts_key_from="10.0.0.9", preflight__key_from={"rc": 4})
        self.assertRefused("tunnel that is switched off", accounts_key_from="10.0.0.2", secure_vps_wireguard_manage=False, preflight__key_from={"rc": 5})
        self.assertEqual(run_preflight(accounts_key_from="", preflight__key_from={"skipped": True}), [])

    def test_sshd_must_really_listen_on_22_whatever_its_own_files_say(self):
        socket = "ActiveState=active\nListen=0.0.0.0:{0} (Stream)\nListen=[::]:{0} (Stream)"
        held = 'LISTEN 0 128 {0}:{1} 0.0.0.0:* users:(("sshd",pid={2},fd=3),("systemd",pid=1,fd=90))'
        idle = {"preflight__ssh_service": listing("MainPID=0"), "preflight__listeners": listing(held.format("0.0.0.0", 9090, 1))}
        self.assertEqual(run_preflight(preflight__ssh_socket=listing(socket.format(22)), **idle), [])
        self.assertRefused("port 22", preflight__ssh_socket=listing(socket.format(2222)), **idle)
        self.assertEqual(run_preflight(preflight__ssh_socket=listing(socket.format(2222).replace("=active", "=inactive"))), [], "a socket unit that is off does not listen")
        self.assertRefused("port 22", preflight__listeners=listing(held.format("[::]", 2222, 700)))
        self.assertRefused("port 22", preflight__listeners=listing(held.format("0.0.0.0", 22, 700) + "\n" + held.format("0.0.0.0", 2222, 700)))
        others = [held.format("0.0.0.0", 22, 700), held.format("127.0.0.1", 6010, 7001), held.format("0.0.0.0", 443, 70)]  # a forwarded port of a session, another program
        self.assertEqual(run_preflight(preflight__listeners=listing("\n".join(others))), [])

    def test_the_host_must_listen_for_ssh_on_22_and_use_apt_and_systemd(self):
        self.assertRefused("port 22", preflight__sshd_config={"stdout": "port 2222\n"})
        self.assertRefused("port 22", preflight__sshd_config={"stdout": "port 22\nport 2222\n"})
        self.assertRefused("supported system", ansible_facts={"os_family": "RedHat", "service_mgr": "systemd", "all_ipv4_addresses": [], "interfaces": []})

    def test_encrypted_dns_needs_the_named_interface(self):
        self.assertRefused("primary network interface", secure_vps_dns_dot_enabled=True, secure_vps_primary_iface="ens99")
        self.assertEqual(run_preflight(secure_vps_dns_dot_enabled=True, secure_vps_primary_iface="eth0"), [])
        self.assertEqual(run_preflight(secure_vps_dns_dot_enabled=False, secure_vps_primary_iface="ens99"), [])

    def test_encrypted_dns_that_programs_would_skip_is_refused_before_anything_changes(self):
        def problems(rc, **values):
            return run_preflight(secure_vps_dns_dot_enabled=True, preflight__other_resolver={"rc": rc}, **values)
        self.assertEqual([name for name, _ in problems(1)], ["Programs will use the encrypted resolver"])
        for rc, values in ((0, {}), (2, {}), (1, {"preflight__resolved": {"status": {"ActiveState": "inactive"}}}),
                           (1, {"preflight__resolv_conf": {"stat": {"lnk_source": "/run/systemd/resolve/stub-resolv.conf"}}})):
            self.assertEqual(problems(rc, **values), [], (rc, values))
        self.assertEqual([name for name, _ in problems(1, preflight__resolv_conf={"stat": {"lnk_source": "/run/systemd/resolve/resolv.conf"}})],
                         ["Programs will use the encrypted resolver"], "that file names the provider's resolvers")
        self.assertEqual(run_preflight(preflight__other_resolver={"rc": 1}), [], "encrypted DNS is off")

    def test_no_failure_message_prints_a_value(self):
        for task in flatten(role_tasks("preflight")):
            if "ansible.builtin.assert" in task:
                message = str(task["ansible.builtin.assert"].get("fail_msg", ""))
                for forbidden in ("secure_vps_tunnel_subnet }}", "peer }}", "item.address", "item.public_key", "accounts_key_from }}"):
                    self.assertNotIn(forbidden, message, task["name"])


class AdministratorKeyTests(unittest.TestCase):
    PATTERN = yaml.safe_load(read_text(os.path.join(ROOT, "roles", "accounts", "vars", "main.yml")))["accounts__pubkey_pattern"]

    def key_line(self, var, existing):
        task = task_named("accounts", "The administrator key that will be in place")
        context = {"accounts_admin_pubkey": var, "accounts__existing_admin_key": existing}
        return evaluate(task["ansible.builtin.set_fact"]["accounts__admin_key_line"], context)

    def available(self, line):
        task = task_named("accounts", "An administrator key is available")
        context = {"accounts__admin_key_line": line, "accounts__pubkey_pattern": self.PATTERN}
        return not [e for e in [task["ansible.builtin.assert"]["that"]] if not environment(context).compile_expression(e)(**context)]

    @staticmethod
    def stored(text):
        import base64
        return {"content": base64.b64encode(text.encode()).decode()}

    def test_a_supplied_key_is_used(self):
        self.assertEqual(self.key_line(f"  {KEY}  ", {"skipped": True}), KEY)

    def test_an_empty_value_keeps_only_an_existing_managed_key_and_drops_its_source_restriction_prefix(self):
        for stored in (f'from="10.0.0.2" {KEY}\n', f"{KEY}\n"):
            line = self.key_line("", self.stored(stored))
            self.assertEqual(line, KEY)
            self.assertTrue(self.available(line))

    def test_an_empty_value_on_a_fresh_host_is_refused(self):
        line = self.key_line("", {"skipped": True})
        self.assertEqual(line, "")
        self.assertFalse(self.available(line))

    def test_an_empty_value_with_a_damaged_existing_file_is_refused(self):
        for damaged in ("garbage\n", "", 'from="10.0.0.2" not a key\n'):
            self.assertFalse(self.available(self.key_line("", self.stored(damaged))), damaged)

    def test_the_key_file_is_always_written_from_the_chosen_key_and_the_restriction_waits_for_the_confirmation(self):
        task = task_named("accounts", "Admin key file")
        self.assertNotIn("when", task, "the key file must not be skipped when the variable is empty: it is rewritten from the key that is in place")
        content = task["ansible.builtin.copy"]["content"]
        base = {"accounts__admin_key_line": KEY, "accounts_key_from": "10.0.0.2", "accounts__access_marker": {"stat": {"exists": False}}}
        render = lambda ctx: environment(ctx).from_string(content).render(**ctx)  # noqa: E731
        self.assertEqual(render(base), KEY + "\n")
        self.assertEqual(render(dict(base, accounts__access_marker={"stat": {"exists": True}})), f'from="10.0.0.2" {KEY}\n')
        self.assertEqual(render(dict(base, accounts_key_from="", accounts__access_marker={"stat": {"exists": True}})), KEY + "\n")

    def test_an_empty_variable_keeps_every_key_of_the_existing_file(self):
        value = task_named("accounts", "The administrator key that will be in place")["ansible.builtin.set_fact"]["accounts__admin_key_line"]
        kept = f"{KEY}\n{KEY} second-device"
        content = base64.b64encode(f'from="10.0.0.2" {kept}\n'.encode()).decode()
        self.assertEqual(value_of(value, {"accounts_admin_pubkey": "", "accounts__existing_admin_key": {"content": content}}), kept)
        self.assertTrue(self.available(kept), "a file with a second key is valid")
        self.assertFalse(self.available(f"garbage\n{KEY}"))
        self.assertEqual(value_of(value, {"accounts_admin_pubkey": KEY + "\n", "accounts__existing_admin_key": {"content": content}}), KEY)

    def test_each_key_of_the_file_is_judged_by_its_own_size(self):
        rules = task_named("accounts", "A key that ssh-keygen rejects")["ansible.builtin.assert"]["that"]
        short, long, modern = "1024 SHA256:a old (RSA)", "4096 SHA256:b big (RSA)", "256 SHA256:c new (ED25519)"
        for output, accepted in ((modern, True), (long, True), (f"{modern}\n{long}", True), (short, False), (f"{long}\n{short}", False), (f"{modern}\n{short}", False)):
            context = {"item": {"rc": 0, "stdout": output}}
            self.assertIs(all(environment(context).compile_expression(rule)(**context) for rule in rules), accepted, output)

    def test_the_key_is_checked_by_ssh_keygen_before_any_change(self):
        names = [t["name"] for t in role_tasks("accounts")]
        check = next(i for i, n in enumerate(names) if n.startswith("The keys that will be installed are valid"))
        for first_change in ("Groups for SSH login", "Admin account", "Root-owned directory", "Admin key file"):
            self.assertLess(check, next(i for i, n in enumerate(names) if n.startswith(first_change)), first_change)


class AgentIsOptInTests(unittest.TestCase):
    def test_the_agent_account_is_off_by_default(self):
        self.assertIs(role_defaults("accounts")["accounts_agent_enabled"], False)
        self.assertIs(role_defaults("preflight")["accounts_agent_enabled"], False)
        self.assertIs(role_defaults("verify_baseline")["accounts_agent_enabled"], False)

    def test_nothing_agent_specific_is_created_unless_it_is_enabled(self):
        for prefix in ("Agent account", "Agent key file", "Agent sudo rule", "Emergency kill switch"):
            when = task_named("accounts", prefix).get("when")
            conditions = when if isinstance(when, list) else [when]
            self.assertIn("accounts_agent_enabled | bool", conditions, f"{prefix} must be conditional on accounts_agent_enabled")

    def test_turning_it_off_revokes_access_without_deleting_the_account(self):
        task = task_named("accounts", "The agent account is turned off")
        self.assertIn("agent-access off", task["ansible.builtin.command"])
        text = read_text(os.path.join(ROOT, "roles", "accounts", "tasks", "main.yml"))
        self.assertNotIn("state: absent", text.split("The agent account is turned off")[1])  # nothing is deleted
        self.assertNotIn("userdel", text)

    def test_the_example_does_not_turn_it_on(self):
        values = yaml.safe_load(read_text(os.path.join(ROOT, "examples", "host_vars.yml")))
        self.assertIs(values["accounts_agent_enabled"], False)


class FirewallOwnershipTests(unittest.TestCase):
    BASE = {"secure_vps_wireguard_manage": True, "secure_vps_wireguard_port": 51820, "secure_vps_tunnel_iface": "wg0", "secure_vps_netdata_enabled": False,
            "secure_vps_services": [], "ufw_baseline__access_marker": {"stat": {"exists": False}}, "ufw_baseline__ssh_public_before": True}

    def rules(self, **overrides):
        context = dict(self.BASE, **overrides)
        context["ufw_baseline__ufw_rules"] = evaluate(task_named("ufw_baseline", "Build the list of baseline rules")["ansible.builtin.set_fact"]["ufw_baseline__ufw_rules"], context)
        add = task_named("ufw_baseline", "Add the rules for the declared services")
        for service in context["secure_vps_services"]:
            if service.get("exposure", "tunnel-only") != "local":
                local = dict(context, item=service)
                context["ufw_baseline__ufw_rules"] = evaluate(add["ansible.builtin.set_fact"]["ufw_baseline__ufw_rules"], local)
        return context["ufw_baseline__ufw_rules"]

    def test_every_rule_it_adds_carries_the_ownership_comment(self):
        text = read_text(os.path.join(ROOT, "roles", "ufw_baseline", "tasks", "main.yml"))
        comments = [c for c in re.findall(r"comment '([^']*)", text) if c != ".*"]  # ".*" is the pattern that strips a comment off a rule to delete it
        self.assertGreaterEqual(len(comments), 6)
        for comment in comments:
            self.assertTrue(comment.startswith("secure-vps: "), comment)
        services = [{"id": "web", "protocol": "tcp", "port": 443, "exposure": "public"}, {"id": "db", "port": 5432}]
        for rule in self.rules(secure_vps_services=services, secure_vps_netdata_enabled=True):
            self.assertIn("comment 'secure-vps: ", rule)

    def test_the_tunnel_mode_rules(self):
        rules = self.rules()
        self.assertIn("allow 51820/udp comment 'secure-vps: wireguard'", rules)
        self.assertIn("allow in on wg0 to any port 22 proto tcp comment 'secure-vps: ssh via tunnel'", rules)
        self.assertIn("allow 22/tcp comment 'secure-vps: transitional ssh'", rules)

    def test_the_temporary_public_ssh_rule_exists_only_while_unconfirmed_and_only_if_ssh_was_public(self):
        marker = {"stat": {"exists": True}}
        self.assertNotIn("allow 22/tcp comment 'secure-vps: transitional ssh'", self.rules(ufw_baseline__access_marker=marker))
        self.assertNotIn("allow 22/tcp comment 'secure-vps: transitional ssh'", self.rules(ufw_baseline__ssh_public_before=False))

    def test_without_a_tunnel_ssh_is_rate_limited_and_nothing_mentions_the_tunnel(self):
        rules = self.rules(secure_vps_wireguard_manage=False, secure_vps_netdata_enabled=True)
        self.assertEqual(rules, ["limit 22/tcp comment 'secure-vps: ssh rate limited'"])

    def test_declared_services_become_public_or_tunnel_rules(self):
        services = [{"id": "web", "protocol": "tcp", "port": 443, "exposure": "public"}, {"id": "db", "port": 5432}, {"id": "internal", "port": 9000, "exposure": "local"}]
        rules = self.rules(secure_vps_services=services)
        self.assertIn("allow 443/tcp comment 'secure-vps: web'", rules)
        self.assertIn("allow in on wg0 to any port 5432 proto tcp comment 'secure-vps: db via tunnel'", rules)
        self.assertFalse([r for r in rules if "9000" in r])

    def obsolete(self, added, wanted):
        context = {"ufw_baseline__ufw_added": {"stdout_lines": added}, "ufw_baseline__ufw_rules": wanted}
        return evaluate(task_named("ufw_baseline", "Managed rules that earlier runs added")["ansible.builtin.set_fact"]["ufw_baseline__obsolete"], context)

    def test_only_unwanted_rules_with_the_ownership_comment_are_obsolete(self):
        added = ["Added user rules (see 'ufw status' for running firewall):",
                 "ufw allow 51820/udp comment 'secure-vps: wireguard'",
                 "ufw allow 60000/udp comment 'secure-vps: wireguard'",
                 "ufw allow 22/tcp comment 'secure-vps: transitional ssh'",
                 "ufw allow 8080/tcp comment 'somebody elses rule'",
                 "ufw allow 9090/tcp"]
        wanted = ["allow 51820/udp comment 'secure-vps: wireguard'"]
        self.assertEqual(self.obsolete(added, wanted), ["ufw allow 60000/udp comment 'secure-vps: wireguard'", "ufw allow 22/tcp comment 'secure-vps: transitional ssh'"])
        self.assertEqual(self.obsolete(added, [r[4:] for r in added if "secure-vps" in r]), [])

    def test_the_delete_command_is_the_rule_without_its_comment(self):
        task = task_named("ufw_baseline", "Remove the obsolete managed rules")
        command = evaluate(task["ansible.builtin.command"], {"item": "ufw allow in on wg0 to any port 22 proto tcp comment 'secure-vps: ssh via tunnel'"}) \
            if False else environment().from_string(task["ansible.builtin.command"]).render(item="ufw allow in on wg0 to any port 22 proto tcp comment 'secure-vps: ssh via tunnel'")
        self.assertEqual(command, "ufw --force delete allow in on wg0 to any port 22 proto tcp")

    def test_obsolete_rules_are_removed_after_the_new_ones_are_added_and_before_the_firewall_is_enabled(self):
        names = [t["name"] for t in role_tasks("ufw_baseline")]
        add, remove, enable = (next(i for i, n in enumerate(names) if n.startswith(p)) for p in ("Add missing rules", "Remove the obsolete", "Enable ufw"))
        self.assertLess(add, remove)
        self.assertLess(remove, enable)

    def test_a_tunnel_only_service_needs_the_tunnel(self):
        task = task_named("ufw_baseline", "Validate the declared services")
        service = {"id": "db", "port": 5432}
        self.assertEqual(self.failed(task, service, secure_vps_wireguard_manage=True), [])
        self.assertTrue(self.failed(task, service, secure_vps_wireguard_manage=False))
        self.assertTrue(self.failed(task, {"id": "ssh2", "port": 22, "exposure": "public"}, secure_vps_wireguard_manage=True))

    @staticmethod
    def failed(task, service, **values):
        context = dict(values, item=service)
        env = environment(context)
        return [e for e in task["ansible.builtin.assert"]["that"] if not env.compile_expression(e)(**context)]


class PlaybookOrderTests(unittest.TestCase):
    def roles(self):
        play = yaml.safe_load(read_text(os.path.join(ROOT, "playbooks", "baseline.yml")))[0]
        return [r["role"].split(".")[-1] if isinstance(r, dict) else r.split(".")[-1] for r in play["roles"]], play

    def test_inputs_are_checked_first_the_firewall_comes_last_and_the_cutover_tool_precedes_the_ssh_hardening(self):
        roles, _ = self.roles()
        self.assertEqual(roles[0], "preflight")
        self.assertEqual(roles[-1], "ufw_baseline")
        self.assertLess(roles.index("access_cutover"), roles.index("ssh_hardening"))
        self.assertLess(roles.index("accounts"), roles.index("ssh_hardening"))
        self.assertLess(roles.index("base_packages"), roles.index("fail2ban_ignore"))

    def test_the_run_ends_by_saying_what_is_still_open(self):
        _, play = self.roles()
        self.assertTrue(any("include_role" in str(t) and "status" in str(t) for t in play["post_tasks"]))

    def test_tunnel_only_roles_are_skipped_when_the_tunnel_is_not_managed(self):
        play = self.roles()[1]
        conditional = {r["role"].split(".")[-1]: r.get("when", "") for r in play["roles"] if isinstance(r, dict)}
        for role in ("wireguard_bootstrap", "fail2ban_ignore"):
            self.assertIn("secure_vps_wireguard_manage", conditional[role])

    def test_a_clean_copy_of_the_defaults_is_not_shared_between_roles_in_a_conflicting_way(self):
        # the shared variables must have the same default everywhere (the generator refuses otherwise); this guards the new roles specifically
        names = ("secure_vps_wireguard_manage", "secure_vps_access_state_dir", "accounts_agent_enabled", "accounts_key_from")
        seen = {}
        for role in ("preflight", "access_cutover", "accounts", "ufw_baseline", "verify_baseline", "ssh_hardening", "monitoring_agent", "monitoring_netdata"):
            defaults = copy.deepcopy(role_defaults(role))
            for name in names:
                if name in defaults:
                    self.assertEqual(seen.setdefault(name, defaults[name]), defaults[name], f"{role}: {name}")


if __name__ == "__main__":
    unittest.main()
