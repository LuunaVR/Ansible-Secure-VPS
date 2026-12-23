import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "roles", "monitoring_agent", "files"))
from vpsmon import freeze  # noqa: E402


class FreezeTests(unittest.TestCase):
    def test_pairing(self):
        t = freeze.Tracker(load=lambda: 0.5)
        t.on_freeze(1_000_000_000)
        row = t.on_thaw(1_000_157_000)
        self.assertEqual(row["freeze_ms"], 157.0)
        self.assertEqual(row["load1"], 0.5)
        self.assertIsNone(row["probe_ms"])
        self.assertIsNone(t.frozen_at)

    def test_thaw_without_freeze_is_ignored(self):
        self.assertIsNone(freeze.Tracker().on_thaw(5))

    def test_lost_thaw_is_reported_on_next_freeze(self):
        t = freeze.Tracker()
        self.assertFalse(t.on_freeze(1))
        self.assertTrue(t.on_freeze(2))

    def test_next_window_start_predicts_the_next_cadence_slot(self):
        last = 1000.0
        lead = freeze.WINDOW_LEAD_S
        # just after a freeze: next window starts `lead` seconds before last + 300
        self.assertEqual(freeze.next_window_start(last, 1010.0), 1300.0 - lead)
        # inside the lead time of the next slot (too late to start): skip to the following slot
        self.assertEqual(freeze.next_window_start(last, 1300.0 - lead + 1), 1600.0 - lead)
        # long after the last known freeze: still the next slot on the 300 s grid
        self.assertEqual(freeze.next_window_start(last, 2000.0), 2200.0 - lead)

    def test_window_covers_the_observed_cadence_jitter(self):
        # observed gaps between freezes ran from 287 s to 310 s
        start = freeze.next_window_start(0.0, 1.0)
        end = start + freeze.WINDOW_LEN_S
        for gap in (287, 296, 300, 303, 310, 315):
            self.assertTrue(start <= gap <= end, gap)

    def test_match_window_uses_the_covering_window_only(self):
        windows = [{"start": 100, "end": 114, "max_ms": 140.0}, {"start": 400, "end": 414, "max_ms": 3.0}]
        self.assertEqual(freeze.match_window(windows, 106), 140.0)
        self.assertEqual(freeze.match_window(windows, 405), 3.0)
        self.assertIsNone(freeze.match_window(windows, 250))
        self.assertIsNone(freeze.match_window([], 106))

    def test_csv_roundtrip_and_summary(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f.csv")
            base = 1_800_000_000
            for i, (dur, probe) in enumerate([(100, 90), (150, 140), (300, None), (160, 150)]):
                freeze.append_row({"ts": base + i * 300, "freeze_ms": dur, "probe_ms": probe, "load1": 0.1}, path)
            rows = freeze.read_rows(path)
            self.assertEqual(len(rows), 4)
            s = freeze.summarize(rows)
            self.assertEqual(s["count"], 4)
            self.assertEqual(s["max_ms"], 300)
            self.assertEqual(s["gap_median_s"], 300)
            self.assertEqual(s["probe_max_ms"], 150)
            self.assertIn("4 freezes", freeze.format_stats(rows, "t"))

    def test_by_hour_buckets(self):
        base = 1_800_000_000
        rows = [{"ts": base, "freeze_ms": 100, "probe_ms": None, "load1": 0}, {"ts": base + 60, "freeze_ms": 300, "probe_ms": None, "load1": 0}]
        out = freeze.by_hour(rows)
        self.assertEqual(sum(v["count"] for v in out.values()), 2)
        self.assertEqual(list(out.values())[0]["max_ms"], 300)

    def test_split_lines_keeps_partial_and_handles_two_lines_in_one_chunk(self):
        lines, rest = freeze.split_lines(b"", b'{"a":1}\n{"b":2}\n{"c"')
        self.assertEqual(lines, ['{"a":1}', '{"b":2}'])
        self.assertEqual(rest, b'{"c"')
        lines, rest = freeze.split_lines(rest, b':3}\n')
        self.assertEqual(lines, ['{"c":3}'])
        self.assertEqual(rest, b"")

    def test_unmatched_freeze_is_not_believed_without_evidence(self):
        self.assertEqual(freeze.stuck_verdict(45, thaw_seen_in_journal=True, write_blocked=False), "late")
        self.assertEqual(freeze.stuck_verdict(45, False, write_blocked=False), "ok")   # writes work: nothing is frozen
        self.assertEqual(freeze.stuck_verdict(5, False, write_blocked=True), "ok")      # blocked but not long yet
        self.assertEqual(freeze.stuck_verdict(15, False, write_blocked=True), "warning")
        self.assertEqual(freeze.stuck_verdict(90, False, write_blocked=True), "critical")

    def test_fresh_journal_finds_a_thaw_the_follower_has_not_delivered(self):
        import json as _json
        lines = "\n".join(_json.dumps(x) for x in (
            {"__REALTIME_TIMESTAMP": "1000000", "MESSAGE": "info: guest-fsfreeze called"},
            {"__REALTIME_TIMESTAMP": "1295000", "MESSAGE": "info: guest-fsthaw called"}))

        class Child:
            def poll(self):
                return 0

            def communicate(self, timeout=None):
                return lines, None
        fj = freeze.FreshJournal(popen=lambda *a, **k: Child())
        self.assertEqual(fj.thaw_after(1_000_000), 1_295_000)
        self.assertIsNone(fj.thaw_after(1_295_000))  # only a later thaw counts

        def boom(*a, **k):
            raise OSError("journalctl missing")
        self.assertIsNone(freeze.FreshJournal(popen=boom).thaw_after(1_000_000))

    def test_fresh_journal_never_stacks_stuck_children_and_never_waits_for_them(self):
        import subprocess as _sp
        spawned = []

        class Stuck:
            alive = True

            def __init__(self):
                spawned.append(self)
                self.killed = False

            def poll(self):
                return None if self.alive else -9

            def communicate(self, timeout=None):
                raise _sp.TimeoutExpired("journalctl", timeout)

            def kill(self):
                self.killed = True  # a child in uninterruptible sleep stays alive after kill: alive is unchanged
        fj = freeze.FreshJournal(popen=lambda *a, **k: Stuck(), timeout=0.01)
        for _ in range(10):  # ten checks during a genuine prolonged freeze
            self.assertIsNone(fj.thaw_after(1_000_000))
        self.assertEqual(len(spawned), 1)            # only one child ever existed
        self.assertTrue(spawned[0].killed)
        spawned[0].alive = False                     # the filesystem thawed and the child finally exited
        self.assertIsNone(fj.thaw_after(1_000_000))
        self.assertEqual(len(spawned), 2)            # now a new read is allowed

    def test_late_deliveries_are_recorded_and_read_back(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "lag.csv")
            base = 1_800_000_000
            freeze.append_lag(base, "thaw", 44.6, path)
            freeze.append_lag(base + 300, "freeze", 2.5, path)
            rows = freeze.read_lag(path, since_ts=base)
            self.assertEqual([(e, l) for _, e, l in rows], [("thaw", 44.6), ("freeze", 2.5)])
            self.assertEqual(freeze.read_lag(path, since_ts=base + 100), [(base + 300, "freeze", 2.5)])
            self.assertEqual(freeze.read_lag(os.path.join(d, "missing.csv")), [])

    def test_recording_a_late_delivery_never_raises(self):
        freeze.append_lag(1_800_000_000, "thaw", 3.0, "/nonexistent-dir/\0/lag.csv")  # must not raise

    def test_write_check_detects_a_blocked_write_and_does_not_stack_threads(self):
        import threading
        release = threading.Event()
        calls = []

        def stuck_writer():
            calls.append(1)
            release.wait(5)
        wc = freeze.WriteCheck(writer=stuck_writer)
        self.assertTrue(wc.blocked(timeout=0.2))
        self.assertTrue(wc.blocked(timeout=0.2))   # still stuck: reported again without a second thread
        self.assertEqual(len(calls), 1)
        release.set()
        wc.thread.join(2)
        self.assertFalse(wc.blocked(timeout=1.0))  # a new check can start once the old one finished

    def test_write_check_passes_when_writes_work(self):
        wc = freeze.WriteCheck(writer=lambda: None)
        self.assertFalse(wc.blocked(timeout=1.0))

    def test_empty_summary(self):
        self.assertEqual(freeze.summarize([]), {})
        self.assertIn("no data", freeze.format_stats([], "x"))


class TornLineTests(unittest.TestCase):
    """A crash can cut the last line of a file short. The daily digest reads these files, so one bad line must not stop it for good."""

    def read(self, reader, header, good, torn):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x.csv")
            with open(path, "wb") as fh:
                fh.write("\n".join([header, good, torn, good, ""]).encode() + b"\xff\xfe\n")
            return reader(path)

    def test_freezes(self):
        for torn in ("2026-01-01T00:0", "2026-01-01T00:05:00Z", "2026-01-01T00:05:00Z,15", "2026-01-01T00:02026-01-01T00:10:00Z,1,,1"):
            self.assertEqual(len(self.read(freeze.read_rows, "ts_utc,freeze_ms,probe_ms,load1", "2026-01-01T00:00:00Z,150.0,,0.1", torn)), 3 if torn.endswith(",15") else 2, torn)

    def test_journal_delays(self):
        for torn in ("2026-01-01T00:0", "2026-01-01T00:05:00Z,freeze"):
            self.assertEqual(len(self.read(freeze.read_lag, "ts_utc,event,lag_s", "2026-01-01T00:00:00Z,freeze,2.5", torn)), 2, torn)


if __name__ == "__main__":
    unittest.main()
