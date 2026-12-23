import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "roles", "monitoring_agent", "files"))
from vpsmon import digest, notify  # noqa: E402


class DigestTests(unittest.TestCase):
    def test_trend_higher_is_better(self):
        pct, worse = digest.trend([90, 90], [100, 100], "higher")
        self.assertAlmostEqual(pct, -10.0)
        self.assertFalse(worse)
        self.assertTrue(digest.trend([80], [100], "higher")[1])

    def test_trend_lower_is_better(self):
        self.assertTrue(digest.trend([130], [100], "lower")[1])
        self.assertFalse(digest.trend([95], [100], "lower")[1])

    def test_trend_missing_data(self):
        self.assertIsNone(digest.trend([], [1], "higher"))
        self.assertIsNone(digest.trend([1], [0], "higher"))

    def test_parse_sadf_cpu(self):
        text = ("# hostname;interval;timestamp;CPU;%user;%nice;%system;%iowait;%steal;%idle\n"
                "h;60;2026-12-09 13:00:00 UTC;-1;1.0;0.0;1.0;0.0;0.50;97.5\n"
                "h;60;2026-12-09 13:01:00 UTC;-1;1.0;0.0;1.0;0.0;1.50;96.5\n"
                "h;60;2026-12-08 01:00:00 UTC;-1;1.0;0.0;1.0;0.0;9.00;90.0\n")
        since = 1_796_820_000.0  # 2026-12-09 12:40 UTC, excludes the old row
        avg_s, max_s, busy = digest.parse_sadf_cpu(text, since)
        self.assertAlmostEqual(avg_s, 1.0)
        self.assertEqual(max_s, 1.5)
        self.assertAlmostEqual(busy, 3.0)

    def test_parse_sadf_cpu_empty(self):
        self.assertIsNone(digest.parse_sadf_cpu("", 0))

    def test_read_probe_and_col(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "b.csv")
            with open(p, "w") as fh:
                fh.write("ts_utc,sb_1t_eps,ghz\n2026-12-09T06:00:00Z,2000,5.1\n2026-12-09T07:00:00Z,2100,\n")
            rows = digest.read_probe(p, "ts_utc")
            self.assertEqual(len(rows), 2)
            self.assertEqual(digest.col(rows, "sb_1t_eps"), [2000.0, 2100.0])
            self.assertEqual(digest.col(rows, "ghz"), [5.1])
            self.assertEqual(digest.read_probe(os.path.join(d, "missing.csv")), [])

    def test_probe_summary_flags_regressions_and_builds_the_network_field(self):
        import tempfile
        now = 1_800_000_000.0
        def stamp(offset):
            import datetime as dt
            return dt.datetime.fromtimestamp(now - offset, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "probe.csv")
            with open(p, "w") as fh:
                fh.write("ts_utc,speed,ping,loss\n")
                for days in (5, 4, 3):          # the prior week: fast
                    fh.write(f"{stamp(days * 86400)},100,1.0,0\n")
                for hours in (2, 1):            # the last day: 30 percent slower
                    fh.write(f"{stamp(hours * 3600)},70,1.5,1\n")
            probe = {"csv": p, "trends": [{"column": "speed", "label": "Speed", "better": "higher"}],
                     "network": {"column": "ping", "loss_column": "loss", "target": "198.51.100.1"}}
            flags, field = digest.probe_summary(probe, now)
            self.assertEqual(flags, ["Speed is 30% worse than last week"])
            self.assertEqual(field[0], "Network (24h)")
            self.assertIn("1.5 ms to 198.51.100.1", field[1])
            self.assertIn("2 lossy checks", field[1])
            self.assertEqual(digest.probe_summary({"csv": os.path.join(d, "none.csv")}, now), ([], None))

    def test_ssh_failures_split_inside_and_outside_the_tunnel(self):
        text = "\n".join([
            "Invalid user ubuntu from 203.0.113.5 port 5",
            "Failed publickey for adm from 10.0.0.2 port 7 ssh2",
            "User root from 10.0.0.2 not allowed because none of user's groups are listed in AllowGroups",
            "Accepted publickey for adm from 10.0.0.2 port 9 ssh2",
            "Connection closed by authenticating user adm 10.0.0.2 port 9 [preauth]"])
        self.assertEqual(digest.ssh_failures(text, tunnel_prefix="10.0.0."), (3, 1))
        self.assertEqual(digest.ssh_failures(text, allowed_sources=("10.0.0.2", "203.0.113.5")), (3, 0))
        self.assertEqual(digest.ssh_failures("", "10.0.0."), (0, 0))

    def test_a_forged_source_or_failure_phrase_inside_a_name_does_not_change_the_counts(self):
        text = "\n".join([
            "Failed password for invalid user x from 10.0.0.5 from 203.0.113.9 port 22 ssh2",                 # really from outside the tunnel
            "Connection closed by invalid user Failed password for adm 203.0.113.9 port 5 [preauth]"])        # not a failure line
        self.assertEqual(digest.ssh_failures(text, tunnel_prefix="10.0.0."), (1, 1))

    def test_logins_are_counted_only_from_the_start_of_a_line(self):
        text = "Accepted publickey for adm from 10.0.0.2 port 9 ssh2\nInvalid user x Accepted publickey for adm from 10.0.0.2 port 1 from 203.0.113.9 port 5"
        self.assertEqual([m.group(1) for m in digest.SSH_ACCEPTED.finditer(text)], ["adm"])

    def test_updates_summary_separates_security_and_reboot(self):
        apt = ["Inst libpopt0 [1] (2 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [amd64])", "Inst vim [1] (2 Ubuntu:26.04/resolute-updates [amd64])"]
        text, pending, sec, reboot = digest.updates_summary(apt)
        self.assertEqual((text, pending, sec, reboot), ("2 pending (1 security)", 2, 1, "no reboot needed"))
        self.assertEqual(digest.updates_summary([])[0], "none pending")
        self.assertEqual(digest.updates_summary([], ["linux-image-7.0"], True)[3], "reboot needed (kernel)")
        self.assertEqual(digest.updates_summary([], ["libc6"], True)[3], "reboot needed")

    def test_change_summary_groups_by_category_and_skips_noise(self):
        lines = ["37656  user_exec", "344  systemd_units", "62  modules", "30  sudoers", "23  sshd", "18  cron", "9  wireguard", "4  pam", "total  key"]
        top, more = digest.change_summary(lines, {"systemd_units": "Services", "sudoers": "Sudo Rules", "sshd": "SSH Config", "cron": "Scheduled Jobs", "wireguard": "WireGuard Config", "pam": "PAM Config"})
        self.assertEqual(top[0], ("Services", 344))
        self.assertEqual(len(top), 5)
        self.assertEqual(more, 1)
        self.assertNotIn("user_exec", [x[0] for x in top])
        self.assertNotIn("modules", [x[0] for x in top])

    def test_expected_post_reboot_alarm_does_not_count_as_attention(self):
        alarms = [("system_reboot_detection", "WARNING"), ("disk_space_usage", "CRITICAL")]
        self.assertEqual(digest.relevant_alarms(alarms), [("disk_space_usage", "CRITICAL")])
        self.assertEqual(digest.relevant_alarms(None), [])

    def test_parse_iso(self):
        self.assertEqual(digest.parse_iso("2026-12-09T13:00:00Z"), 1796821200.0)
        self.assertIsNone(digest.parse_iso(""))
        self.assertIsNone(digest.parse_iso("yesterday"))

    def test_size_formatting(self):
        self.assertEqual(digest.fmt_gb(3 * 1024 ** 3), "3.0")
        self.assertEqual(digest.fmt_ms(157), "157 ms")
        self.assertEqual(digest.fmt_ms(1173), "1.2 s")



class OwnCheckTests(unittest.TestCase):
    def test_the_verification_asking_sshd_is_not_a_failed_login_but_an_empty_name_from_outside_is(self):
        self.assertEqual(digest.ssh_failures("Invalid user  from 127.0.0.1 port 40000\nInvalid user  from ::1 port 40001", "10.0.0."), (0, 0))
        self.assertEqual(digest.ssh_failures("Invalid user  from 203.0.113.9 port 40000\nInvalid user x from 127.0.0.1 port 40001", "10.0.0."), (2, 2))


class DigestDeliveryTests(unittest.TestCase):
    """The exit code of the daily run: a unit that shows as failed every day hides a real failure."""

    def run_main(self, webhooks, answer=(True, 204)):
        """(exit code, log, messages sent, messages left in the queue)."""
        sent, err = [], io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "hooks.env")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(webhooks)
            state = os.path.join(d, "lib", "state.json")
            with mock.patch.object(notify, "WEBHOOK_FILE", path), mock.patch.object(notify, "STATE_FILE", state), mock.patch.object(notify, "_UNCONFIGURED_TOLD", set()), \
                    mock.patch.object(notify, "_REFUSED_TOLD", set(), create=True), mock.patch.object(digest, "build", return_value=([], [])), \
                    mock.patch.object(notify, "POST", lambda url, payload, **kw: (sent.append(payload), answer)[1]), contextlib.redirect_stderr(err):
                code = digest.main([])
            left = len(notify.State(os.path.join(os.path.dirname(state), "undelivered.json")).read().get("messages", []))
        return code, err.getvalue(), len(sent), left

    def test_a_digest_without_a_webhook_is_not_a_failure_and_is_not_queued(self):
        for webhooks in ("", "VPS_SYSTEM=https://example.com/hook/1\n", "VPS_DIGEST=\n"):
            code, log, sent, left = self.run_main(webhooks)
            self.assertEqual((code, log.count("\n"), sent, left), (0, 1, 0, 0), webhooks)
            self.assertIn("channel digest are not configured", log)

    def test_a_configured_channel_that_cannot_be_reached_is_a_failure(self):
        code, _, _, left = self.run_main("VPS_DIGEST=https://example.com/hook/1\n", answer=(False, -1))
        self.assertEqual(code, 1)
        self.assertEqual(left, 1)  # it arrives late instead
        self.assertEqual(self.run_main('VPS_DIGEST="https://example.com/hook/1"\n')[0], 1)

    def test_a_delivered_digest(self):
        self.assertEqual(self.run_main("VPS_DIGEST=https://example.com/hook/1\n"), (0, "", 1, 0))


class UpdateTests(unittest.TestCase):
    def summary(self, **result):
        with mock.patch.object(digest.subprocess, "run", **result):
            return digest.updates_summary(digest.simulated_upgrade())[0]

    def test_a_failed_apt_get_is_unknown_and_not_nothing_to_update(self):
        self.assertEqual(self.summary(return_value=mock.Mock(returncode=100, stdout="Reading package lists...\n")), "unknown")
        self.assertEqual(self.summary(side_effect=digest.subprocess.TimeoutExpired("apt-get", 30)), "unknown")

    def test_a_simulated_upgrade_is_counted(self):
        out = "Reading package lists...\nInst libx [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst liby [1] (2 Ubuntu:24.04/noble [amd64])\nConf libx (2)\n"
        self.assertEqual(self.summary(return_value=mock.Mock(returncode=0, stdout=out)), "2 pending (1 security)")
        self.assertEqual(self.summary(return_value=mock.Mock(returncode=0, stdout="Reading package lists...\n")), "none pending")


if __name__ == "__main__":
    unittest.main()
