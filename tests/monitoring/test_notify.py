import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "roles", "monitoring_agent", "files"))
from vpsmon import notify  # noqa: E402


class FakeClock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = notify.State(os.path.join(self.tmp.name, "state.json"))
        self.sent = []
        self.clock = FakeClock()
        notify.now = self.clock
        notify.POST = lambda url, payload, **kw: (self.sent.append((url, payload)) or (True, 204))
        self.hooks = {"VPS_SYSTEM": "https://example.invalid/system", "VPS_SECURITY": "https://example.invalid/security"}

    def tearDown(self):
        self.tmp.cleanup()

    def test_embed_shape_and_limits(self):
        e = notify.build_embed("warning", "x" * 500, "d" * 9000, [("n", "v" * 5000), ("a", "b", False)], ts=0)
        self.assertEqual(e["color"], notify.COLORS["warning"])
        self.assertLessEqual(len(e["title"]), 256)
        self.assertLessEqual(len(e["description"]), 4000)
        self.assertLessEqual(len(e["fields"][0]["value"]), 1000)
        self.assertEqual(e["timestamp"], "1970-01-01T00:00:00.000Z")
        self.assertFalse(e["fields"][1]["inline"])

    def test_no_footer_and_no_host_identifiers(self):
        import socket
        e = notify.build_embed("info", "Title", "body", [("a", "b")], ts=0)
        self.assertNotIn("footer", e)
        self.assertNotIn(socket.gethostname(), str(e))

    def test_info_icon_is_plain_emoji(self):
        self.assertNotIn("\u2139", notify.ICONS["info"])

    def test_title_case_rules(self):
        tc = notify.title_case
        self.assertEqual(tc("configuration changed for the firewall"), "Configuration Changed for the Firewall")
        self.assertEqual(tc("Alarm: system_ram_usage"), "Alarm: system_ram_usage")
        self.assertEqual(tc("SSH login failed"), "SSH Login Failed")
        self.assertEqual(tc("WireGuard config changed"), "WireGuard Config Changed")
        self.assertEqual(tc("back to normal: ok"), "Back to Normal: Ok")

    def test_discord_timestamp_markup(self):
        self.assertEqual(notify.when(1800000000.9), "<t:1800000000:R>")
        self.assertEqual(notify.when(1800000000, "f"), "<t:1800000000:f>")

    def test_text_somebody_else_chose_is_shown_as_inline_code_without_links_or_control_characters(self):
        self.assertEqual(notify.plain("[Verify](https://example.com/login)"), "`[Verify](https://example.com/login)`")
        self.assertEqual(notify.plain("a`b\nc"), "`a'b c`")
        self.assertEqual(notify.plain(""), "`-`")
        long = notify.plain("x" * 500)
        self.assertLessEqual(len(long), 66)
        self.assertTrue(long.endswith("…`"))

    def test_the_cooldown_records_cannot_grow_without_limit(self):
        with mock.patch.object(notify, "EVENT_MAX", 20):  # a small cap keeps the test fast: the logic is the same
            for i in range(70):
                self.clock.t += 1
                self.assertTrue(notify.notify("security", "info", "t", key=f"k{i}", cooldown=60, state=self.state, hooks=self.hooks))
        events = self.state.update(lambda data: dict(data["events"]))
        self.assertLessEqual(len(events), 21)
        self.assertIn("k69", events)      # the newest is kept
        self.assertNotIn("k0", events)    # the oldest went first

    def test_cooldown_records_older_than_a_week_are_forgotten(self):
        old, recent = self.clock.t - 8 * 86400, self.clock.t - 3600
        self.state.update(lambda data: data.setdefault("events", {}).update({"old": {"last": old, "suppressed": 0}, "recent": {"last": recent, "suppressed": 0}}))
        notify.notify("security", "info", "t", key="new", cooldown=60, state=self.state, hooks=self.hooks)
        self.assertEqual(sorted(self.state.update(lambda data: dict(data["events"]))), ["new", "recent"])

    def test_an_unconfigured_channel_is_quiet_records_nothing_and_does_not_crash(self):
        # Discord is optional and can be set up later: a missing file or channel must not raise, must not repeat a warning on every event and must not mark
        # anything as announced, so a problem that is still there is announced once the webhook exists.
        self.assertEqual(notify.load_webhooks(os.path.join(self.tmp.name, "does-not-exist.env")), {})
        notify._UNCONFIGURED_TOLD.clear()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            for _ in range(3):
                self.assertFalse(notify.send("system", "info", "t", hooks={}))
                self.assertFalse(notify.notify("system", "info", "t", key="k", cooldown=60, state=self.state, hooks={}))
                self.assertFalse(notify.alert("p", "system", "critical", "t", state=self.state, hooks={}))
                self.assertFalse(notify.resolve("p", "system", "t", state=self.state, hooks={}))
        self.assertEqual(err.getvalue().count("not configured"), 1)
        self.assertEqual(self.sent, [])
        self.assertEqual(self.state.update(lambda data: dict(data)), {})
        self.assertTrue(notify.alert("p", "system", "critical", "t", state=self.state, hooks=self.hooks))
        self.assertEqual(len(self.sent), 1)

    def test_payload_never_overrides_webhook_identity(self):
        notify.send("system", "info", "t", hooks=self.hooks)
        payload = self.sent[0][1]
        self.assertNotIn("username", payload)
        self.assertNotIn("avatar_url", payload)

    def test_cooldown_suppresses_and_reports_count(self):
        for _ in range(3):
            notify.notify("system", "warning", "t", key="k", cooldown=600, state=self.state, hooks=self.hooks)
        self.assertEqual(len(self.sent), 1)
        self.clock.t += 601
        notify.notify("system", "warning", "t", key="k", cooldown=600, state=self.state, hooks=self.hooks)
        self.assertEqual(len(self.sent), 2)
        names = [f["name"] for f in self.sent[1][1]["embeds"][0].get("fields", [])]
        self.assertIn("Repeats", names)

    def test_alert_once_remind_and_resolve_with_duration(self):
        self.assertTrue(notify.alert("p", "system", "critical", "down", state=self.state, hooks=self.hooks, renotify=1800))
        self.assertFalse(notify.alert("p", "system", "critical", "down", state=self.state, hooks=self.hooks, renotify=1800))
        self.clock.t += 1801
        self.assertTrue(notify.alert("p", "system", "critical", "down", state=self.state, hooks=self.hooks, renotify=1800))
        self.assertIn("(Ongoing)", self.sent[-1][1]["embeds"][0]["title"])
        self.clock.t += 120
        self.assertTrue(notify.resolve("p", "system", "back", state=self.state, hooks=self.hooks))
        fields = {f["name"]: f["value"] for f in self.sent[-1][1]["embeds"][0]["fields"]}
        self.assertEqual(fields["Duration"], "32m 1s")
        self.assertFalse(notify.resolve("p", "system", "back", state=self.state, hooks=self.hooks))

    def fail_delivery(self):
        notify.POST = lambda url, payload, **kw: (False, -1)

    def restore_delivery(self):
        notify.POST = lambda url, payload, **kw: (self.sent.append((url, payload)) or (True, 204))

    def test_a_failed_alert_delivery_is_retried_instead_of_being_forgotten(self):
        self.fail_delivery()
        self.assertFalse(notify.alert("listener", "security", "critical", "unexpected", state=self.state, hooks=self.hooks))  # no reminder interval
        self.restore_delivery()
        self.assertTrue(notify.alert("listener", "security", "critical", "unexpected", state=self.state, hooks=self.hooks))  # raised again on the next check
        self.assertEqual(len(self.sent), 1)
        self.assertFalse(notify.alert("listener", "security", "critical", "unexpected", state=self.state, hooks=self.hooks))  # now it is on record: no duplicate

    def test_a_failed_escalation_and_a_failed_reminder_are_retried(self):
        self.assertTrue(notify.alert("e", "system", "warning", "w", state=self.state, hooks=self.hooks, renotify=1800))
        self.fail_delivery()
        self.assertFalse(notify.alert("e", "system", "critical", "c", state=self.state, hooks=self.hooks, renotify=1800))
        self.restore_delivery()
        self.assertTrue(notify.alert("e", "system", "critical", "c", state=self.state, hooks=self.hooks, renotify=1800))  # the escalation is told after all
        self.clock.t += 1801
        self.fail_delivery()
        self.assertFalse(notify.alert("e", "system", "critical", "c", state=self.state, hooks=self.hooks, renotify=1800))
        self.restore_delivery()
        self.assertTrue(notify.alert("e", "system", "critical", "c", state=self.state, hooks=self.hooks, renotify=1800))  # the reminder is retried

    def test_a_failed_recovery_message_is_retried_with_the_full_duration(self):
        notify.alert("p", "system", "critical", "down", state=self.state, hooks=self.hooks)
        self.clock.t += 120
        self.fail_delivery()
        self.assertFalse(notify.resolve("p", "system", "back", state=self.state, hooks=self.hooks))
        self.restore_delivery()
        self.assertTrue(notify.resolve("p", "system", "back", state=self.state, hooks=self.hooks))
        self.assertIn("2m", str(self.sent[-1][1]))  # the duration of the whole outage
        self.assertFalse(notify.resolve("p", "system", "back", state=self.state, hooks=self.hooks))  # and only once

    def test_alert_escalation_is_always_sent(self):
        self.assertTrue(notify.alert("e", "system", "warning", "w", state=self.state, hooks=self.hooks))
        self.assertFalse(notify.alert("e", "system", "warning", "w", state=self.state, hooks=self.hooks))
        self.assertTrue(notify.alert("e", "system", "critical", "c", state=self.state, hooks=self.hooks))
        self.assertEqual(self.sent[-1][1]["embeds"][0]["color"], notify.COLORS["critical"])

    def test_humanize(self):
        self.assertEqual(notify.humanize(59), "59s")
        self.assertEqual(notify.humanize(3661), "1h 1m")
        self.assertEqual(notify.humanize(90000), "1d 1h")

    def test_webhook_file_parsing(self):
        path = os.path.join(self.tmp.name, "w.env")
        with open(path, "w") as fh:
            fh.write("# c\nVPS_A=https://x/y=z\n\nVPS_B = https://q\n")
        self.assertEqual(notify.load_webhooks(path), {"VPS_A": "https://x/y=z", "VPS_B": "https://q"})


if __name__ == "__main__":
    unittest.main()
