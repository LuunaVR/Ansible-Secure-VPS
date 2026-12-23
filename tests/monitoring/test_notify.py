import contextlib
import io
import json
import os
import re
import socket
import stat
import sys
import tempfile
import threading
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


class Isolated(unittest.TestCase):
    """A state directory, a clock and a delivery of its own for each test."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, "lib")
        self.spare = os.path.join(self.tmp.name, "run")
        os.mkdir(self.spare)
        self.clock = FakeClock()
        self.answer = (True, 204)
        self.sent = []
        self.hooks = {name: f"https://example.invalid/{channel}" for channel, name in notify.CHANNELS.items()}
        for name, value in (("now", self.clock), ("POST", self.deliver), ("SPARE_DIR", self.spare), ("_UNSAVED", {})):
            patcher = mock.patch.object(notify, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.state = notify.State(os.path.join(self.dir, "state.json"))
        self.err = io.StringIO()
        redirect = contextlib.redirect_stderr(self.err)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def deliver(self, url, payload, **kw):
        if self.answer[0]:
            self.sent.append((url.rsplit("/", 1)[1], payload["embeds"][0]))
        return self.answer

    def titles(self):
        return [embed["title"].split(" ", 1)[1] for _, embed in self.sent]


class UndeliveredTests(Isolated):
    """An event happens once: when its message cannot be delivered, nothing raises it again, so it must wait for the network instead of being lost."""

    def event(self, title="Unexpected SSH Login", **kw):
        return notify.notify("security", "critical", title, "Somebody logged in.", [("User", "`x`")], state=self.state, hooks=self.hooks, **kw)

    def flush(self):
        return notify.flush(state=self.state, hooks=self.hooks)

    def queued(self):
        with open(os.path.join(self.dir, "undelivered.json"), encoding="utf-8") as fh:
            return json.load(fh)["messages"]

    def test_an_event_from_an_outage_arrives_late_once_and_says_when_it_happened(self):
        self.answer = (False, -1)
        self.assertFalse(self.event())
        self.clock.t += 3600
        self.assertEqual(self.flush(), 0)  # still down: it keeps waiting
        self.answer = (True, 204)
        self.assertEqual((self.flush(), self.flush()), (1, 0))
        self.assertEqual(self.titles(), ["Unexpected SSH Login (Late)"])
        embed = self.sent[0][1]
        self.assertIn("1970-01-12 13:46 UTC", embed["description"])
        self.assertIn("Somebody logged in.", embed["description"])
        self.assertEqual(embed["timestamp"], "1970-01-12T13:46:40.000Z")
        self.assertEqual(embed["fields"][0]["value"], "`x`")

    def test_the_order_is_kept_and_each_message_leaves_the_queue_as_soon_as_it_is_delivered(self):
        self.answer = (False, 503)
        for title in ("One", "Two", "Three"):
            self.event(title)
        answers = [(True, 204), (False, 503)]
        with mock.patch.object(notify, "POST", lambda url, payload, **kw: (self.deliver(url, payload), answers.pop(0))[1]):
            self.assertEqual(self.flush(), 1)
        self.assertEqual([m["title"] for m in self.queued()], ["Two", "Three"])
        self.answer = (True, 204)
        self.assertEqual(self.flush(), 2)
        self.assertEqual(self.titles(), ["Two (Late)", "Three (Late)"])

    def test_a_message_without_an_answer_gets_one_more_try_and_no_third(self):
        self.answer = (False, notify.UNANSWERED)
        self.event("Lost Or Not", key="k", cooldown=600)
        self.assertFalse(self.event("Lost Or Not", key="k", cooldown=600))  # it counts as sent, so the cooldown runs
        self.assertEqual([m["title"] for m in self.queued()], ["Lost Or Not"])
        self.flush()  # still no answer
        self.assertEqual(self.queued(), [])
        self.event("Second")
        self.answer = (True, 204)
        self.assertEqual(self.flush(), 1)
        self.assertEqual(self.titles(), ["Second (Late)"])

    def test_a_deleted_webhook_neither_fills_the_queue_nor_blocks_it(self):
        for status in (401, 404):
            self.answer = (False, status)
            self.event()
        self.assertEqual(self.queued(), [])
        self.answer = (False, -1)
        self.event("Before the webhook was deleted")
        self.answer = (False, 404)
        self.flush()
        self.assertEqual(self.queued(), [])

    def test_the_queue_is_capped_and_old_messages_are_dropped(self):
        self.answer = (False, -1)
        with mock.patch.object(notify, "QUEUE_MAX", 5):
            for i in range(8):
                self.event(f"Event {i}")
        self.assertEqual([m["title"] for m in self.queued()], [f"Event {i}" for i in range(3, 8)])
        self.clock.t += notify.QUEUE_KEEP + 1
        self.answer = (True, 204)
        self.assertEqual(self.flush(), 0)
        self.assertEqual(self.sent, [])

    def test_repeats_during_an_outage_are_one_message(self):
        self.answer = (False, -1)
        for _ in range(4):
            self.event("SSH Login Failed", key="ssh-fail-other", cooldown=600)
        self.assertEqual(len(self.queued()), 1)

    def test_the_file_is_private_and_holds_no_webhook_address(self):
        self.answer = (False, -1)
        self.event()
        path = os.path.join(self.dir, "undelivered.json")
        with open(path, encoding="utf-8") as fh:
            self.assertNotIn("example.invalid", fh.read())
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def killed(self, url, payload, **kw):
        raise SystemExit  # a reboot or a restart ends the process while it is sending

    def test_an_event_survives_a_process_that_is_stopped_while_it_is_sending(self):
        with mock.patch.object(notify, "POST", self.killed), self.assertRaises(SystemExit):
            self.event("SSH Login", key="k", cooldown=600)
        self.assertEqual(self.flush(), 0)  # it could still be on its way
        self.clock.t += notify.QUEUE_HOLD
        self.assertEqual((self.flush(), self.flush()), (1, 0))
        self.assertEqual(self.titles(), ["SSH Login (Late)"])

    def test_a_problem_survives_a_process_that_is_stopped_while_it_is_sending(self):
        def alert(severity="critical"):
            return notify.alert("svc-x", "security", severity, "Security service down: x", renotify=3600, state=self.state, hooks=self.hooks)

        def stopped(severity="critical"):
            with mock.patch.object(notify, "POST", self.killed), self.assertRaises(SystemExit):
                alert(severity)
        stopped()
        self.assertEqual((alert(), alert()), (True, False))  # the next check tells it, once
        stopped("warning")
        self.assertEqual((alert("warning"), alert("warning")), (True, False))
        self.clock.t += 3601
        stopped("warning")
        self.assertEqual((alert("warning"), alert("warning")), (True, False))
        self.assertIn("(Ongoing)", self.titles()[-1])

    def test_a_recovery_survives_a_process_that_is_stopped_while_it_is_sending(self):
        def alert():
            return notify.alert("svc-x", "security", "critical", "Security service down: x", state=self.state, hooks=self.hooks)

        def resolve():
            return notify.resolve("svc-x", "security", "x is running again", state=self.state, hooks=self.hooks)
        alert()
        self.clock.t += 120
        with mock.patch.object(notify, "POST", self.killed), self.assertRaises(SystemExit):
            resolve()
        self.assertEqual((resolve(), resolve()), (True, False))
        self.assertIn("2m", str(self.sent[-1]))
        # The problem comes back while the recovery is still being sent: it is a new problem, and the recovery does not remove it.
        alert()

        def slow(url, payload, **kw):
            with mock.patch.object(notify, "POST", self.deliver):
                self.assertTrue(alert())
            return self.deliver(url, payload)
        with mock.patch.object(notify, "POST", slow):
            self.assertTrue(resolve())
        self.assertFalse(alert())
        self.assertTrue(resolve())

    def test_a_message_that_is_being_sent_is_left_to_its_sender(self):
        def slow(url, payload, **kw):
            self.assertEqual(self.flush_with(self.deliver), 0)  # the health check runs meanwhile
            return self.deliver(url, payload)
        with mock.patch.object(notify, "POST", slow):
            self.assertTrue(self.event("SSH Login"))
        self.assertEqual(self.titles(), ["SSH Login"])
        self.assertEqual(self.queued(), [])

    def flush_with(self, post):
        with mock.patch.object(notify, "POST", post):
            return self.flush()

    def test_a_clock_that_was_ahead_once_silences_nothing(self):
        self.clock.t += 30 * 86400
        self.event("Ban", key="ban", cooldown=600)
        notify.alert("p", "system", "critical", "down", renotify=1800, state=self.state, hooks=self.hooks)
        self.clock.t -= 30 * 86400
        self.assertTrue(self.event("Ban", key="ban", cooldown=600))
        self.assertTrue(notify.alert("p", "system", "critical", "down", renotify=1800, state=self.state, hooks=self.hooks))
        self.assertFalse(self.event("Ban", key="ban", cooldown=600))
        self.assertFalse(notify.alert("p", "system", "critical", "down", renotify=1800, state=self.state, hooks=self.hooks))

    def test_a_problem_that_a_loop_checks_again_is_not_queued_as_well(self):
        self.answer = (False, -1)
        notify.alert("svc-x", "security", "critical", "Security service down: x", state=self.state, hooks=self.hooks)
        self.answer = (True, 204)
        self.assertEqual(self.flush(), 0)
        self.assertTrue(notify.alert("svc-x", "security", "critical", "Security service down: x", state=self.state, hooks=self.hooks))


class PostTests(unittest.TestCase):
    """The real post() against a real local socket: what counts as "not sent" and what as "may have arrived"."""

    def serve(self, reply):
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        requests = []

        def run():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                with conn, conn.makefile("rb") as request:  # read all of it: closing a connection with unread data resets it
                    head = b"".join(iter(request.readline, b"\r\n"))
                    requests.append(request.read(int(re.search(rb"(?i)content-length: (\d+)", head).group(1))))
                    conn.sendall(reply)
        threading.Thread(target=run, daemon=True).start()
        return f"http://127.0.0.1:{server.getsockname()[1]}/hook", requests

    def post(self, url):
        with mock.patch.object(notify.time, "sleep"):
            return notify.post(url, {"a": 1}, timeout=5)

    def test_an_accepted_message(self):
        url, requests = self.serve(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        self.assertEqual((self.post(url), requests), ((True, 204), [b'{"a": 1}']))

    def test_a_message_without_an_answer_is_sent_only_once(self):
        url, requests = self.serve(b"")
        self.assertEqual(self.post(url), (False, notify.UNANSWERED))
        self.assertEqual(len(requests), 1)

    def test_no_connection_means_not_sent(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
        self.assertEqual(self.post(f"http://127.0.0.1:{port}/hook"), (False, -1))


class UnwritableStateTests(Isolated):
    """A full or read-only disk is exactly when a message matters. A path below a regular file cannot be written on any system, not even by root."""

    def setUp(self):
        super().setUp()
        blocker = os.path.join(self.tmp.name, "file")
        with open(blocker, "w", encoding="utf-8"):
            pass
        self.state = notify.State(os.path.join(blocker, "state.json"))

    def check_all(self):
        for _ in range(5):
            notify.alert("svc-x", "security", "critical", "Security service down: x", renotify=3600, state=self.state, hooks=self.hooks)
            notify.notify("security", "warning", "SSH login failed", key="k", cooldown=600, state=self.state, hooks=self.hooks)
        self.assertEqual(self.titles(), ["Security Service Down: X", "SSH Login Failed"])
        self.clock.t += 700
        notify.notify("security", "warning", "SSH login failed", key="k", cooldown=600, state=self.state, hooks=self.hooks)
        self.assertEqual(self.sent[-1][1]["fields"][-1]["value"], "4 suppressed")
        self.assertTrue(notify.resolve("svc-x", "security", "x is running again", state=self.state, hooks=self.hooks))
        self.assertTrue(self.state.error)

    def test_messages_go_out_once_with_the_spare_directory(self):
        self.check_all()
        self.assertEqual(notify._UNSAVED, {})  # another process (the next timer run) sees the same state
        self.assertEqual(sorted(os.listdir(self.spare)), ["state.json", "state.json.lock", "undelivered.json", "undelivered.json.lock"])

    def test_messages_go_out_once_without_any_place_to_write(self):
        with mock.patch.object(notify, "SPARE_DIR", os.path.join(self.tmp.name, "missing")):
            self.state = notify.State(self.state.path)
            self.check_all()

    def test_the_state_returns_to_its_file_when_the_disk_is_writable_again(self):
        notify.alert("svc-x", "security", "critical", "Security service down: x", state=self.state, hooks=self.hooks)
        os.remove(os.path.dirname(self.state.path))
        self.assertFalse(notify.alert("svc-x", "security", "critical", "Security service down: x", state=self.state, hooks=self.hooks))
        self.assertIsNone(self.state.error)
        with open(self.state.path, encoding="utf-8") as fh:
            self.assertIn("svc-x", json.load(fh)["problems"])
        self.assertNotIn("state.json", os.listdir(self.spare))


    def test_waiting_messages_return_to_the_disk_even_when_they_cannot_be_delivered_yet(self):
        self.answer = (False, -1)
        notify.notify("security", "warning", "SSH login failed", state=self.state, hooks=self.hooks)
        self.assertIn("undelivered.json", os.listdir(self.spare))
        os.remove(os.path.dirname(self.state.path))
        self.assertEqual(notify.flush(state=self.state, hooks=self.hooks), 0)
        self.assertNotIn("undelivered.json", os.listdir(self.spare))  # it does not survive a reboot there
        with open(os.path.join(os.path.dirname(self.state.path), "undelivered.json"), encoding="utf-8") as fh:
            self.assertEqual([m["title"] for m in json.load(fh)["messages"]], ["SSH login failed"])


class LinkTests(Isolated):
    def load(self, text):
        path = os.path.join(self.tmp.name, "hooks.env")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        with mock.patch.object(notify, "_REFUSED_TOLD", set(), create=True), mock.patch.object(notify, "WEBHOOK_FILE", "webhooks.env"):
            return [notify.load_webhooks(path), notify.load_webhooks(path)][1]

    def test_a_link_that_cannot_be_used_is_refused_and_never_printed(self):
        for value in ('"https://example.com/hook/S3CRET"', "https://example.com/hook/S3 CRET", "example.com/hook/S3CRET", "http://example.com/hook/S3CRET", "https://example.com/hook/S3CRET\x07"):
            self.err.truncate(0)
            self.assertEqual(self.load(f"VPS_SECURITY={value}\nVPS_SYSTEM=https://example.com/hook/2\n"), {"VPS_SYSTEM": "https://example.com/hook/2"}, value)
            self.assertEqual(self.err.getvalue().count("the value of VPS_SECURITY in webhooks.env is not a plain https link"), 1, value)
            self.assertNotIn("CRET", self.err.getvalue())

    def test_a_bare_link_with_an_equals_sign_is_not_repeated_in_the_message(self):
        self.load("https://example.com/hook/S3CRET?wait=true\n")
        self.assertIn("a line in webhooks.env", self.err.getvalue())
        self.assertNotIn("S3CRET", self.err.getvalue())

    def test_ordinary_links_and_empty_values_pass(self):
        self.assertEqual(self.load("VPS_SYSTEM=https://example.com:8443/api/webhooks/1/a-B_c?thread_id=5\nVPS_DIGEST=\n"),
                         {"VPS_SYSTEM": "https://example.com:8443/api/webhooks/1/a-B_c?thread_id=5", "VPS_DIGEST": ""})
        self.assertEqual(self.err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
