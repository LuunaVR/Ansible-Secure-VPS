"""The boot notice: was the last shutdown a normal one? Only the system manager's own journal lines say so."""
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "roles", "monitoring_agent", "files"))
from vpsmon import boot  # noqa: E402

BASE = 1_800_000_000
RUNNING = [(1, "Starting vpsmon-heartbeat.service - External heartbeat ping (dead-man's switch)..."), (1, "vpsmon-heartbeat.service: Deactivated successfully."),
           (1, "Finished vpsmon-heartbeat.service - External heartbeat ping (dead-man's switch).")] * 20
LOGOUT = [(2100, "Stopped target default.target - Main User Target."), (2100, "Stopped target timers.target - Timers."),
          (2100, "Reached target shutdown.target - Shutdown."), (2100, "Reached target exit.target - Exit the Session.")]
SHUTDOWN = [(1, "Stopped target multi-user.target - Multi-User System."), (1, "Reached target shutdown.target - System Shutdown."), (1, "Shutting down.")]


class BootNoticeTests(unittest.TestCase):
    def sent_after(self, lines):
        """What the notice sends when the previous boot ended with these (PID, message) lines."""
        journal = "\n".join(json.dumps({"__REALTIME_TIMESTAMP": str((BASE + i) * 1_000_000), "_PID": str(pid), "MESSAGE": text}) for i, (pid, text) in enumerate(lines))
        sent = []
        with mock.patch.object(boot.subprocess, "run", return_value=mock.Mock(stdout=journal)), mock.patch.object(boot.time, "sleep"), \
                mock.patch.object(boot.time, "time", return_value=BASE + 600.0), mock.patch.object(boot, "open", lambda path: io.StringIO("60.0 50.0"), create=True), \
                mock.patch.object(boot.notify, "send", lambda channel, severity, title, *a, **k: sent.append((channel, severity, title))):
            boot.main()
        self.assertEqual(sent[1:], [("uptime", "ok", "Back Online")])
        return sent[0]

    def test_a_normal_restart_is_a_plain_notice(self):
        self.assertEqual(self.sent_after(RUNNING + SHUTDOWN), ("system", "info", "Server Started"))

    def test_a_crash_is_critical(self):
        self.assertEqual(self.sent_after(RUNNING), ("system", "critical", "Unexpected Reboot"))

    def test_a_crash_after_a_logout_is_still_critical(self):
        # the manager of a user session stops its own targets and reaches its own "shutdown" target at every logout
        self.assertEqual(self.sent_after(LOGOUT + RUNNING), ("system", "critical", "Unexpected Reboot"))

    def test_without_an_earlier_journal_nothing_is_claimed(self):
        self.assertEqual(self.sent_after([]), ("system", "info", "Server Started"))


if __name__ == "__main__":
    unittest.main()
