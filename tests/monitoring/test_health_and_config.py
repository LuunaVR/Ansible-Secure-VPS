"""Monitoring configuration and the two new tools: the security.json built from the variables (listeners, units for the health check), the health check
that is independent of the security watcher, and the narrow command Netdata may run as root."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collection"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "roles", "monitoring_agent", "files"))
from _helpers import ROOT, environment, read_text, role_defaults  # noqa: E402
from vpsmon import health, netdata_bridge, notify  # noqa: E402

import yaml  # noqa: E402


def render_config(**overrides):
    values = dict(role_defaults("monitoring_agent"))
    values.update(yaml.safe_load(read_text(os.path.join(ROOT, "roles", "monitoring_agent", "vars", "main.yml"))))
    values.update(secure_vps_tunnel_subnet="10.0.0.0/24", secure_vps_services=[], secure_vps_netdata_enabled=False)
    values.update(overrides)
    template = read_text(os.path.join(ROOT, "roles", "monitoring_agent", "templates", "security.json.j2"))
    return json.loads(environment(values).from_string(template).render(**values))


class ConfigurationTests(unittest.TestCase):
    def test_the_tunnel_mode_expects_ssh_and_the_wireguard_port_publicly(self):
        config = render_config()
        self.assertEqual(sorted(config["expected_public_listeners"]), ["tcp:22", "udp:51820"])
        self.assertEqual(config["tunnel_iface"], "wg0")
        self.assertEqual(config["tunnel_prefix"], "10.0.0.")

    def test_without_a_tunnel_no_wireguard_listener_is_expected(self):
        config = render_config(secure_vps_wireguard_manage=False, secure_vps_tunnel_subnet="")
        self.assertEqual(config["expected_public_listeners"], ["tcp:22"])
        self.assertEqual(config["tunnel_prefix"], "")

    def test_a_custom_tunnel_interface_reaches_the_monitor(self):
        self.assertEqual(render_config(secure_vps_tunnel_iface="vpn0")["tunnel_iface"], "vpn0")

    def test_declared_services_become_expected_listeners(self):
        config = render_config(secure_vps_services=[{"id": "web", "port": 443, "exposure": "public"}, {"id": "db", "port": 5432}, {"id": "x", "port": 9, "exposure": "local"}])
        self.assertIn("tcp:443", config["expected_public_listeners"])
        self.assertIn("tcp:5432", config["expected_tunnel_listeners"])
        self.assertFalse([item for item in config["expected_public_listeners"] + config["expected_tunnel_listeners"] if item.endswith(":9")])

    def test_programs_with_expected_udp_sockets_reach_the_watcher(self):
        self.assertEqual(render_config()["expected_udp_programs"], [])
        entries = [{"program": "gameserver.x86_64", "user": "game"}]
        self.assertEqual(render_config(secure_vps_expected_udp_programs=entries)["expected_udp_programs"], entries)

    def test_the_health_check_watches_the_selected_components_and_netdata_but_not_itself_or_the_boot_one_shot(self):
        units = render_config(secure_vps_netdata_enabled=True)["monitoring_units"]
        self.assertEqual(sorted(units), ["netdata.service", "vpsmon-digest.timer", "vpsmon-heartbeat.timer", "vpsmon-security.service"])
        self.assertEqual(render_config(monitoring_agent_components=["boot", "health"])["monitoring_units"], [])
        self.assertIn("vpsmon-freeze.service", render_config(monitoring_agent_components=["freeze"])["monitoring_units"])

    def test_paused_watchers_are_not_expected_to_run(self):
        units = render_config(monitoring_agent_start_watchers=False)["monitoring_units"]
        self.assertNotIn("vpsmon-security.service", units)
        self.assertIn("vpsmon-digest.timer", units)

    def test_the_health_timer_is_a_component_of_its_own_and_defaults_on(self):
        self.assertIn("health", role_defaults("monitoring_agent")["monitoring_agent_components"])
        for name in ("vpsmon-health.service", "vpsmon-health.timer"):
            self.assertTrue(os.path.exists(os.path.join(ROOT, "roles", "monitoring_agent", "files", "systemd", name)))
        for command in ("vpsmon-health", "vpsmon-netdata-notify"):
            self.assertTrue(os.path.exists(os.path.join(ROOT, "roles", "monitoring_agent", "files", "bin", command)))


class Harness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = notify.State(os.path.join(self.tmp.name, "state.json"))
        self.sent = []
        notify.POST = lambda url, payload, **kw: (self.sent.append((url, payload)) or (True, 204))
        self.hooks = {"VPS_SYSTEM": "https://example.invalid/system", "VPS_SECURITY": "https://example.invalid/security"}
        notify._UNCONFIGURED_TOLD.clear()

    def tearDown(self):
        self.tmp.cleanup()


class HealthTests(Harness):
    class Run:
        def __init__(self, down=()):
            self.down = set(down)

        def __call__(self, cmd):
            return type("Done", (), {"returncode": 3 if cmd[-1] in self.down else 0})()

    def test_a_stopped_monitor_is_reported_once_on_the_system_channel_and_recovery_is_announced(self):
        run = self.Run(down={"vpsmon-security.service"})
        for _ in range(3):
            health.check(["vpsmon-security.service", "vpsmon-digest.timer"], run=run, state=self.state, hooks=self.hooks)
        self.assertEqual(len(self.sent), 1)
        url, payload = self.sent[0]
        self.assertEqual(url, self.hooks["VPS_SYSTEM"])
        self.assertIn("Monitoring Service Down", payload["embeds"][0]["title"])
        health.check(["vpsmon-security.service"], run=self.Run(), state=self.state, hooks=self.hooks)
        self.assertEqual(len(self.sent), 2)
        self.assertIn("Running Again", self.sent[1][1]["embeds"][0]["title"])

    def test_it_does_not_depend_on_the_security_watcher_or_the_heartbeat(self):
        source = read_text(os.path.join(ROOT, "roles", "monitoring_agent", "files", "vpsmon", "health.py"))
        self.assertNotIn("security.", source.replace("security.json", "").replace("vpsmon-security", ""))
        self.assertNotIn("heartbeat", source.replace("heartbeat's", "").replace("the heartbeat", ""))

    def test_unit_names_from_the_configuration_are_filtered(self):
        path = os.path.join(self.tmp.name, "security.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"monitoring_units": ["vpsmon-digest.timer", "x; rm -rf /", "../evil.service", 7, "netdata.service"]}, fh)
        self.assertEqual(health.load_units(path), ["vpsmon-digest.timer", "netdata.service"])
        self.assertEqual(health.load_units(os.path.join(self.tmp.name, "missing.json")), [])

    def test_without_a_system_webhook_the_check_is_silent(self):
        with mock.patch.object(notify, "load_webhooks", return_value={}):
            self.assertEqual(health.main([]), 0)
        self.assertEqual(self.sent, [])


class NetdataBridgeTests(Harness):
    def call(self, *argv):
        return netdata_bridge.main(list(argv), state=self.state, hooks=self.hooks)

    def test_an_alarm_is_posted_to_the_system_channel_with_a_netdata_key(self):
        self.assertEqual(self.call("alert", "42", "critical", "disk_space_usage", "CRITICAL", "93%", "Disk space is low"), 0)
        url, payload = self.sent[0]
        self.assertEqual(url, self.hooks["VPS_SYSTEM"])
        self.assertEqual(self.state.update(lambda data: list(data["problems"])), ["netdata-42"])
        self.assertEqual(self.call("resolve", "42", "disk_space_usage"), 0)
        self.assertEqual(self.state.update(lambda data: list(data["problems"])), [])
        self.assertIn("Alarm Cleared", self.sent[-1][1]["embeds"][0]["title"])

    def test_it_cannot_be_used_to_choose_a_channel_a_key_or_an_unknown_severity(self):
        for argv in (("alert", "security", "critical", "a", "s", "v", "i"), ("alert", "1; x", "critical", "a", "s", "v", "i"), ("alert", "-1", "critical", "a", "s", "v", "i"),
                     ("alert", "1", "info", "a", "s", "v", "i"), ("alert", "1", "critical", "a", "s", "v"), ("alert", "1", "critical", "a", "s", "v", "i", "extra"),
                     ("resolve", "1"), ("resolve", "1", "a", "b"), ("--channel", "security"), ("send", "1"), ()):
            self.assertEqual(self.call(*argv), 2, argv)
        self.assertEqual(self.sent, [])
        self.assertEqual(self.state.update(lambda data: dict(data)), {})

    def test_the_texts_are_cleaned_and_limited(self):
        self.call("alert", "7", "warning", "x" * 500, "WARN\nING", "v" * 500, "line one\nline two\x00" + "y" * 1000)
        embed = self.sent[0][1]["embeds"][0]
        self.assertLessEqual(len(embed["title"]), 256)
        self.assertLessEqual(len(embed["description"]), 400)
        self.assertNotIn("\n", embed["description"])
        self.assertNotIn("\x00", str(embed))

    def test_the_sudo_rule_and_the_alarm_script_use_only_the_dedicated_command(self):
        tasks = read_text(os.path.join(ROOT, "roles", "monitoring_netdata", "tasks", "main.yml"))
        self.assertIn("vpsmon-netdata-notify alert *", tasks)
        self.assertNotIn("/usr/local/sbin/vpsmon-notify", tasks)
        script = read_text(os.path.join(ROOT, "roles", "monitoring_netdata", "files", "health_alarm_notify.conf"))
        self.assertNotIn("vpsmon-notify", script.replace("vpsmon-netdata-notify", ""))
        self.assertNotIn("--channel", script)


if __name__ == "__main__":
    unittest.main()
