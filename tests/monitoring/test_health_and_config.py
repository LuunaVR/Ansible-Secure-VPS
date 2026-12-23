"""Monitoring configuration and the two new tools: the security.json built from the variables (listeners, units for the health check), the health check
that is independent of the security watcher, and the narrow command Netdata may run as root."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collection"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "roles", "monitoring_agent", "files"))
from _helpers import ROOT, environment, failed_conditions, find_bash, read_text, render_value, role_defaults, task_named  # noqa: E402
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
        patcher = mock.patch.object(health.time, "sleep")
        self.slept = patcher.start()
        self.addCleanup(patcher.stop)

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

    def test_a_service_that_is_just_restarting_is_not_reported(self):
        run = self.Run(down={"netdata.service"})
        self.slept.side_effect = lambda seconds: run.down.clear()  # it is back when the check looks again
        health.check(["netdata.service", "vpsmon-digest.timer"], run=run, state=self.state, hooks=self.hooks)
        self.assertEqual(self.sent, [])
        self.assertEqual(self.slept.call_count, 1)
        health.check(["netdata.service"], run=run, state=self.state, hooks=self.hooks)
        self.assertEqual(self.slept.call_count, 1, "nothing is down: no waiting")

    def test_the_first_check_waits_until_a_first_setup_is_finished(self):
        timer = read_text(os.path.join(ROOT, "roles", "monitoring_agent", "files", "systemd", "vpsmon-health.timer"))
        self.assertIn("OnActiveSec=5min", timer)
        self.assertNotIn("OnBootSec", timer, "on a server that has been up for longer, it would run at once")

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


class HealthRunTests(Harness):
    """The five-minute run also reports a state that cannot be saved, and sends what could not be delivered."""

    def test_a_state_that_cannot_be_saved_is_one_alert_that_names_the_problem(self):
        blocker, spare = os.path.join(self.tmp.name, "file"), os.path.join(self.tmp.name, "run")
        os.mkdir(spare)
        with open(blocker, "w", encoding="utf-8"):
            pass
        with mock.patch.object(notify, "SPARE_DIR", spare):
            for _ in range(3):  # three timer runs: each is a process of its own, so only the spare directory remembers
                health.check_state(notify.State(os.path.join(blocker, "state.json")), hooks=self.hooks)
                self.assertEqual(notify._UNSAVED, {})
            self.assertEqual(len(self.sent), 1)
            embed = self.sent[0][1]["embeds"][0]
            self.assertIn("Monitoring Cannot Save", embed["title"])
            self.assertRegex(embed["description"], r"cannot be written: \w+")
            os.remove(blocker)
            health.check_state(notify.State(os.path.join(blocker, "state.json")), hooks=self.hooks)
        self.assertEqual(len(self.sent), 2)
        self.assertIn("Can Save", self.sent[1][1]["embeds"][0]["title"])

    def test_the_run_sends_waiting_messages_even_without_a_system_webhook(self):
        with mock.patch.object(notify, "STATE_FILE", self.state.path), mock.patch.object(notify, "load_webhooks", return_value={"VPS_SECURITY": self.hooks["VPS_SECURITY"]}):
            with mock.patch.object(notify, "POST", lambda url, payload, **kw: (False, -1)), contextlib.redirect_stderr(io.StringIO()):
                notify.notify("security", "critical", "Unexpected SSH Login")
            self.assertEqual(health.main([]), 0)
        self.assertEqual([payload["embeds"][0]["title"].split(" ", 1)[1] for _, payload in self.sent], ["Unexpected SSH Login (Late)"])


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

    def test_an_alarm_during_an_outage_and_its_recovery_arrive_later_in_order(self):
        # Netdata reports each change once, so no next check raises it again
        with mock.patch.object(notify, "POST", lambda url, payload, **kw: (False, -1)), contextlib.redirect_stderr(io.StringIO()):
            self.call("alert", "42", "critical", "disk space = 99%", "CRITICAL", "99%", "Disk space is low")
        self.call("resolve", "42", "disk space = 40%")  # the network is back, but the alarm itself has not been told yet
        self.assertEqual(self.sent, [])
        self.assertEqual(notify.flush(state=self.state, hooks=self.hooks), 2)
        titles = [payload["embeds"][0]["title"] for _, payload in self.sent]
        self.assertIn("Alarm: Disk Space = 99% (Late)", titles[0])
        self.assertIn("Alarm Cleared: Disk Space = 40% (Late)", titles[1])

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


@unittest.skipUnless(find_bash(), "bash is not available")
class NetdataScriptTests(unittest.TestCase):
    """The real custom_sender with the variables as Netdata's script sets them: ${name} is the alarm's name, ${alarm} a readable title with the value in it."""

    def forwarded(self, name, title, status):
        script = f"""sudo() {{ printf '%s|' "$@"; }}
. roles/monitoring_netdata/files/health_alarm_notify.conf
name='{name}' alarm='{title}' status={status} alarm_id=42 value_string=93% info='Some text'
custom_sender sysadmin"""
        done = subprocess.run([find_bash(), "-c", script], capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        return done.stdout.split("|")[2:-1]

    def test_the_reboot_alarm_and_anomaly_rates_are_not_forwarded(self):
        for status in ("WARNING", "CLEAR"):
            self.assertEqual(self.forwarded("system_reboot_detection", "System reboot detection = 30s", status), [])
        self.assertEqual(self.forwarded("ml_1min_node_ar", "ML node anomaly rate = 5%", "WARNING"), [])

    def test_other_alarms_are_forwarded(self):
        self.assertEqual(self.forwarded("disk_space_usage", "Disk space usage = 93%", "WARNING"), ["alert", "42", "warning", "Disk space usage = 93%", "WARNING", "93%", "Some text"])
        self.assertEqual(self.forwarded("disk_space_usage", "Disk space usage = 40%", "CLEAR"), ["resolve", "42", "Disk space usage = 40%"])


class PingCollectorTests(unittest.TestCase):
    def jobs(self, **ping):
        values = {"ansible_facts": {"default_ipv4": {"gateway": "192.0.2.1"} if ping else {}}, "monitoring_netdata__gateway_ping": ping or {"skipped": True}}
        text = environment(values, template_file=True).from_string(read_text(os.path.join(ROOT, "roles", "monitoring_netdata", "templates", "ping.conf.j2"))).render(**values)
        return {job["name"]: job["hosts"] for job in yaml.safe_load(text)["jobs"]}

    def test_only_a_gateway_that_answers_is_watched(self):
        self.assertEqual(self.jobs(rc=0)["gateway"], ["192.0.2.1"])
        for ping in ({"rc": 1}, {"rc": 2}, {}):  # no answer, no ping command, no IPv4 gateway
            self.assertEqual(list(self.jobs(**ping)), ["internet"], ping)


class SuppliedLinkTests(unittest.TestCase):
    """The role's own check of the files with the links, evaluated with the expressions of the real tasks."""

    def refused(self, webhooks="", heartbeat=""):
        values = dict(role_defaults("monitoring_agent"), monitoring_agent_webhooks_file="hooks" if webhooks else "", monitoring_agent_heartbeat_url_file="beat" if heartbeat else "")
        values.update(yaml.safe_load(read_text(os.path.join(ROOT, "roles", "monitoring_agent", "vars", "main.yml"))))
        values["monitoring_agent__webhook_line"] = render_value(values["monitoring_agent__webhook_line"], values)
        facts = task_named("monitoring_agent", "Are the supplied links plain https links")
        self.assertIs(facts["no_log"], True)
        env = environment(values)
        env.globals["lookup"] = lambda kind, path: {"hooks": webhooks, "beat": heartbeat}[path]
        for name, expression in facts["ansible.builtin.set_fact"].items():
            values[name] = env.from_string(expression).render(**values).strip()
            self.assertIn(values[name], ("True", "False"))  # nothing of the files leaves the hidden task
        stop = task_named("monitoring_agent", "Stop on a link that could not be used")
        failed = failed_conditions(stop, values)
        return render_value(stop["ansible.builtin.assert"]["fail_msg"], values) if failed else None

    def test_good_files_pass(self):
        self.assertIsNone(self.refused())
        self.assertIsNone(self.refused("# my channels\n\nVPS_SYSTEM=https://example.com/api/webhooks/1/a-B_c\nVPS_DIGEST = https://example.com/x?thread_id=5\nVPS_UPTIME=\n", "https://example.com/ping/1\n"))

    def test_links_that_could_not_be_used_stop_the_run_with_a_message_that_does_not_show_them(self):
        for text in ('VPS_SYSTEM="https://example.com/S3CRET"', "VPS_SYSTEM=https://example.com/S3 CRET", "VPS_SYSTEM=http://example.com/S3CRET", "https://example.com/S3CRET",
                     "export VPS_SYSTEM=https://example.com/S3CRET", "\ufeffVPS_SYSTEM=https://example.com/S3CRET", "VPS_DIGEST=https://example.com/1\nVPS_SYSTEM=example.com/S3CRET"):
            message = self.refused(webhooks=text)
            self.assertIn("monitoring_agent_webhooks_file must hold", message or "", text)
            self.assertNotIn("CRET", message)
        for text in ("https://example.com/S3CRET\n# note", "'https://example.com/S3CRET'", "http://example.com/S3CRET"):
            message = self.refused(heartbeat=text)
            self.assertIn("monitoring_agent_heartbeat_url_file must hold", message or "", text)
            self.assertNotIn("CRET", message)

    def test_the_role_and_the_tools_accept_the_same_links(self):
        link = yaml.safe_load(read_text(os.path.join(ROOT, "roles", "monitoring_agent", "vars", "main.yml")))["monitoring_agent__link"]
        self.assertEqual(link, notify._LINK.pattern)


class Fail2banJournalTests(unittest.TestCase):
    def test_bans_are_written_where_the_monitors_read_them_and_only_on_a_host_with_fail2ban(self):
        import configparser
        task = task_named("monitoring_agent", "Let fail2ban write to the journal")
        copy = task["ansible.builtin.copy"]
        self.assertEqual(copy["dest"], "/etc/fail2ban/fail2ban.d/secure-vps-journal.local")
        parser = configparser.ConfigParser()
        parser.read(os.path.join(ROOT, "roles", "monitoring_agent", "files", copy["src"]), encoding="utf-8")
        self.assertEqual(parser["Definition"]["logtarget"], "SYSOUT")
        env = environment({})
        for there in (True, False):
            self.assertIs(env.compile_expression(task["when"])(monitoring_agent__fail2ban={"stat": {"exists": there}}), there)
        handlers = yaml.safe_load(read_text(os.path.join(ROOT, "roles", "monitoring_agent", "handlers", "main.yml")))
        self.assertIn(task["notify"], [handler["name"] for handler in handlers])


if __name__ == "__main__":
    unittest.main()
