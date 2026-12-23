"""Monitoring of the host's periodic filesystem freezes (QEMU guest agent fsfreeze/fsthaw).

Passive part: the guest agent logs every host command with timestamps; journald cannot persist the 'freeze called' line while the
filesystem is frozen, so both lines of a freeze reach a follower together, after the thaw. Their timestamps are still accurate and give the
freeze duration.

Targeted probe: freezes are very regular, so the next one is predicted from history and a short, gentle write probe (small synced writes
every 25 ms for about 50 s) runs only around that moment. Afterwards the measured stall is matched to the freeze. This costs about
0.5 GB/day of tiny rewrites; it is not continuous benchmarking.
"""
import csv
import datetime as dt
import json
import math
import os
import select
import statistics
import subprocess
import sys
import threading
import time

from vpsmon import notify

CSV_PATH = os.environ.get("VPSMON_FREEZE_CSV", "/var/log/vpsmon/freezes.csv")
LAG_CSV = os.environ.get("VPSMON_LAG_CSV", "/var/log/vpsmon/journal-lag.csv")
LAG_HEADER = ["ts_utc", "event", "lag_s"]
LAG_MIN_S = 2.0          # deliveries later than this are recorded (normal delivery takes 0.2 to 0.4 s)
PROBE_PATH = os.environ.get("VPSMON_FREEZE_PROBE", "/var/lib/vpsmon/freeze-probe.dat")
HEADER = ["ts_utc", "freeze_ms", "probe_ms", "load1"]
WARN_MS, CRIT_MS = 3000, 10000
STUCK_WARN_S, STUCK_CRIT_S = 10, 60
CHECK_AFTER_S = 3        # a freeze without a thaw this long is verified before anything is believed
BLOCKED_AFTER_S = 3.0    # a test write that has not finished after this long counts as blocked
QUIET_AFTER_S = 1800
CADENCE_S = 300          # observed interval between freezes
WINDOW_LEAD_S = 20       # start probing this long before the predicted freeze (the cadence jitters by about 10 s either way)
WINDOW_LEN_S = 50
PROBE_INTERVAL_S = 0.025
SETTLE_S = 4             # wait this long after the window ends before matching
FREEZE_TEXT = "guest-fsfreeze called"
THAW_TEXT = "guest-fsthaw called"


def iso(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Tracker:
    """Pairs freeze and thaw events (timestamps in microseconds)."""

    def __init__(self, load=None):
        self.frozen_at = None
        self._load = load or (lambda: os.getloadavg()[0])

    def on_freeze(self, ts_us):
        lost = self.frozen_at is not None
        self.frozen_at = ts_us
        return lost

    def on_thaw(self, ts_us):
        if self.frozen_at is None:
            return None
        started, self.frozen_at = self.frozen_at, None
        return {"ts": started / 1e6, "freeze_ms": round((ts_us - started) / 1000.0, 1), "probe_ms": None, "load1": round(self._load(), 2)}


def next_window_start(last_freeze, now, cadence=CADENCE_S, lead=WINDOW_LEAD_S):
    """Start time of the next probe window: the first predicted freeze (last + k*cadence) whose window starts at least 2 s from now."""
    k = max(1, math.ceil((now + lead + 2 - last_freeze) / cadence))
    return last_freeze + k * cadence - lead


def match_window(windows, ts):
    """Worst write latency (ms) among windows that cover the timestamp, else None."""
    best = None
    for w in windows:
        if w["start"] <= ts <= w["end"]:
            best = w["max_ms"] if best is None else max(best, w["max_ms"])
    return best


class WindowProbe(threading.Thread):
    """Runs the short probe windows around predicted freezes and keeps the recent results."""

    def __init__(self, get_last_freeze, path=None):
        super().__init__(daemon=True)
        self.get_last = get_last_freeze
        self.path = path or PROBE_PATH
        self.windows = []
        self._lock = threading.Lock()

    def snapshot(self):
        with self._lock:
            return list(self.windows)

    def run_window(self, length=WINDOW_LEN_S):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600)
        start = time.time()
        end = start + length
        worst = 0.0
        try:
            while time.time() < end:
                t0 = time.perf_counter()
                os.pwrite(fd, b"x" * 4096, 0)
                os.fsync(fd)
                worst = max(worst, (time.perf_counter() - t0) * 1000.0)
                time.sleep(PROBE_INTERVAL_S)
        finally:
            os.close(fd)
        with self._lock:
            self.windows = (self.windows + [{"start": start, "end": time.time(), "max_ms": worst}])[-30:]

    def run(self):
        while True:
            last = self.get_last()
            if last is None:
                time.sleep(5)
                continue
            start = next_window_start(last, time.time())
            while time.time() < start:
                time.sleep(min(5.0, max(0.1, start - time.time())))
                if self.get_last() != last:   # a new freeze was seen: re-plan
                    break
            else:
                self.run_window()
                time.sleep(SETTLE_S)


def append_row(row, path=None):
    path = path or CSV_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    new = not os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        if new:
            writer.writerow(HEADER)
        writer.writerow([iso(row["ts"]), row["freeze_ms"], "" if row["probe_ms"] is None else row["probe_ms"], row["load1"]])


def read_rows(path=None, since_ts=0.0):
    path = path or CSV_PATH
    rows = []
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as fh:
            for r in csv.DictReader(fh):
                try:
                    ts = dt.datetime.strptime(r["ts_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
                    row = {"ts": ts, "freeze_ms": float(r["freeze_ms"]), "probe_ms": float(r["probe_ms"]) if r["probe_ms"] else None, "load1": float(r["load1"] or 0)}
                except (ValueError, KeyError, TypeError):
                    continue  # a line cut off by a crash; it must not stop the daily digest
                if ts >= since_ts:
                    rows.append(row)
    except FileNotFoundError:
        pass
    return rows


def append_lag(event_ts, event, lag_s, path=None):
    """Record one late journal delivery. Never raises: monitoring the monitor must not stop the monitor."""
    path = path or LAG_CSV
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        new = not os.path.exists(path)
        with open(path, "a", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            if new:
                writer.writerow(LAG_HEADER)
            writer.writerow([iso(event_ts), event, f"{lag_s:.1f}"])
    except (OSError, ValueError):
        pass


def read_lag(path=None, since_ts=0.0):
    path = path or LAG_CSV
    out = []
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as fh:
            for r in csv.DictReader(fh):
                try:
                    row = (dt.datetime.strptime(r["ts_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp(), r["event"], float(r["lag_s"]))
                except (ValueError, KeyError, TypeError):
                    continue
                if row[0] >= since_ts:
                    out.append(row)
    except FileNotFoundError:
        pass
    return out


def _pct(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * q))]


def summarize(rows):
    """Aggregate statistics for a list of rows (empty dict when there is no data)."""
    if not rows:
        return {}
    durations = [r["freeze_ms"] for r in rows]
    probes = [r["probe_ms"] for r in rows if r["probe_ms"] is not None]
    gaps = [b["ts"] - a["ts"] for a, b in zip(rows, rows[1:])]
    out = {"count": len(rows), "median_ms": statistics.median(durations), "p95_ms": _pct(durations, 0.95), "max_ms": max(durations)}
    if probes:
        out.update(probe_median_ms=statistics.median(probes), probe_max_ms=max(probes))
    if gaps:
        out.update(gap_median_s=statistics.median(gaps), gap_min_s=min(gaps), gap_max_s=max(gaps))
    return out


def by_hour(rows):
    """Per hour-of-day (UTC) count, median and worst freeze, to see whether the pattern changes with the time of day."""
    buckets = {}
    for r in rows:
        buckets.setdefault(dt.datetime.fromtimestamp(r["ts"], dt.timezone.utc).hour, []).append(r["freeze_ms"])
    return {h: {"count": len(v), "median_ms": statistics.median(v), "max_ms": max(v)} for h, v in sorted(buckets.items())}


def backfill(since="-30d", path=None):
    """Rebuild history from the guest agent journal (all boots). Durations only; no probe values."""
    proc = subprocess.run(["journalctl", "-u", "qemu-guest-agent", "--since", since, "-o", "json", "--no-pager"], capture_output=True, text=True, check=False)
    freeze = None
    rows = []
    for line in proc.stdout.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        msg, ts = str(e.get("MESSAGE", "")), int(e.get("__REALTIME_TIMESTAMP", 0))
        if FREEZE_TEXT in msg:
            freeze = ts
        elif THAW_TEXT in msg and freeze is not None:
            rows.append({"ts": freeze / 1e6, "freeze_ms": round((ts - freeze) / 1000.0, 1), "probe_ms": None, "load1": 0})
            freeze = None
    path = path or CSV_PATH
    if os.path.exists(path):
        os.replace(path, path + ".prev")
    for r in rows:
        append_row(r, path)
    return len(rows)


def split_lines(buffer, chunk):
    """Append a raw chunk to the buffer and return (complete_lines, remainder). Avoids buffered readline(), which can hold a second
    line back from select()."""
    data = buffer + chunk
    parts = data.split(b"\n")
    return [p.decode("utf-8", "replace") for p in parts[:-1]], parts[-1]


def finalize(row, probe):
    """Attach the probe measurement, persist the row and raise alerts for abnormal freezes."""
    row["probe_ms"] = None if probe is None else round(probe, 1)
    append_row(row)
    notify.resolve("freeze-stuck", "system", "Freeze Ended")
    notify.resolve("freeze-stuck-critical", "system", "Freeze Ended")
    if row["freeze_ms"] >= WARN_MS:
        sev = "critical" if row["freeze_ms"] >= CRIT_MS else "warning"
        notify.notify("system", sev, f"Long Freeze: {row['freeze_ms'] / 1000:.1f} s",
                      "Writes were blocked. Usual is 0.15 s.",
                      [("Freeze", f"{row['freeze_ms']:.0f} ms"), ("Write Stall", "n/a" if row["probe_ms"] is None else f"{row['probe_ms']:.0f} ms"), ("Load", str(row["load1"]))],
                      key="freeze-long", cooldown=1800)


class FreshJournal:
    """Reads the journal itself (a fresh read, independent of the follower) for a thaw after a freeze.
    At most one journalctl child exists at any time, and a child that will not exit (the filesystem may be frozen) is abandoned
    instead of waited for, so a genuine prolonged freeze cannot pile up blocked processes or hang the watcher."""

    def __init__(self, popen=subprocess.Popen, timeout=10):
        self.popen, self.timeout, self.child = popen, timeout, None

    def thaw_after(self, frozen_at_us):
        """Timestamp (microseconds) of a thaw logged after the freeze, or None (not found, or unknown)."""
        if self.child is not None and self.child.poll() is None:
            return None  # the previous read is still stuck: do not start another
        self.child = None
        cmd = ["journalctl", "-u", "qemu-guest-agent", "--since", f"@{int(frozen_at_us / 1e6) - 1}", "-o", "json", "--no-pager"]
        try:
            child = self.popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        except OSError:
            return None
        self.child = child
        try:
            out, _ = child.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            child.kill()  # not waited for; self.child stays set until it has really exited
            return None
        self.child = None
        for line in out.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            ts = int(e.get("__REALTIME_TIMESTAMP", 0))
            if THAW_TEXT in str(e.get("MESSAGE", "")) and ts > frozen_at_us:
                return ts
        return None


class WriteCheck:
    """Asks the one question that matters: does a small synced write complete right now? Never stacks blocked threads."""

    def __init__(self, path=None, writer=None):
        self.path = path or PROBE_PATH
        self.writer = writer or self._write
        self.thread = None
        self.done = threading.Event()

    def _write(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            os.pwrite(fd, b"y" * 4096, 0)
            os.fsync(fd)
        finally:
            os.close(fd)

    def blocked(self, timeout=BLOCKED_AFTER_S):
        if self.thread is not None and self.thread.is_alive():
            return True  # the previous test write is still stuck
        self.done.clear()

        def run():
            try:
                self.writer()
            finally:
                self.done.set()
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        return not self.done.wait(timeout)


def stuck_verdict(held, thaw_seen_in_journal, write_blocked):
    """Decide what an unmatched freeze means. 'late' = the thaw already exists (delivery was late), 'ok' = writes work, so nothing
    is blocked, 'warning' and 'critical' = writes really are blocked for that long."""
    if thaw_seen_in_journal:
        return "late"
    if not write_blocked:
        return "ok"
    return "critical" if held >= STUCK_CRIT_S else "warning" if held >= STUCK_WARN_S else "ok"


def watch():
    tracker = Tracker()
    state = {"last_freeze": None, "seen": 0, "quiet_alerted": False, "last_check": 0.0}
    probe = WindowProbe(lambda: state["last_freeze"])
    probe.start()
    check = WriteCheck()
    fresh = FreshJournal()
    pending = []
    cmd = ["journalctl", "-u", "qemu-guest-agent", "-f", "-n", "0", "-o", "json", "--no-pager"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, bufsize=0)
    fd = proc.stdout.fileno()
    buf = b""

    def handle(line, arrival=None):
        try:
            e = json.loads(line)
        except ValueError:
            return
        msg, ts = str(e.get("MESSAGE", "")), int(e.get("__REALTIME_TIMESTAMP", 0))
        if arrival is not None and (FREEZE_TEXT in msg or THAW_TEXT in msg):
            lag = arrival - ts / 1e6
            if lag >= LAG_MIN_S:
                append_lag(ts / 1e6, "freeze" if FREEZE_TEXT in msg else "thaw", lag)
            if lag > 5:
                sys.stderr.write(f"vpsmon-freeze: journal delivered a guest agent line {lag:.1f} s late (event time is used, not arrival time)\n")
        if FREEZE_TEXT in msg:
            tracker.on_freeze(ts)
            state["last_freeze"], state["seen"] = ts / 1e6, state["seen"] + 1
            if state["quiet_alerted"]:
                notify.resolve("freeze-cadence", "system", "Freezes Resumed")
                state["quiet_alerted"] = False
        elif THAW_TEXT in msg:
            row = tracker.on_thaw(ts)
            if row:
                pending.append(row)

    while True:
        ready, _, _ = select.select([fd], [], [], 2.0)
        now = time.time()
        if ready:
            chunk = os.read(fd, 65536)
            if not chunk:
                raise SystemExit("journal follower ended")
            lines, buf = split_lines(buf, chunk)
            for line in lines:
                handle(line, now)
        # rows wait until the probe window around them has finished
        for row in [r for r in pending if now - r["ts"] >= WINDOW_LEN_S + SETTLE_S]:
            pending.remove(row)
            finalize(row, match_window(probe.snapshot(), row["ts"]))
        if tracker.frozen_at is not None and now - tracker.frozen_at / 1e6 >= CHECK_AFTER_S and now - state["last_check"] >= 5:
            state["last_check"] = now
            held = now - tracker.frozen_at / 1e6
            thaw = fresh.thaw_after(tracker.frozen_at)
            if thaw:
                sys.stderr.write(f"vpsmon-freeze: thaw was already in the journal; the follower had not delivered it after {held:.0f} s\n")
                row = tracker.on_thaw(thaw)
                if row:
                    pending.append(row)
            else:
                blocked = check.blocked()
                verdict = stuck_verdict(held, False, blocked)
                if verdict == "critical":
                    notify.alert("freeze-stuck-critical", "system", "critical", "Freeze Not Released", f"Writes blocked for {held:.0f} s (a test write is stuck).", renotify=900)
                elif verdict == "warning":
                    notify.alert("freeze-stuck", "system", "warning", "Freeze Taking Long", f"Writes blocked for {held:.0f} s (a test write is stuck). Normal is under 1 s.", renotify=900)
                elif not blocked and held >= STUCK_WARN_S:
                    sys.stderr.write(f"vpsmon-freeze: freeze event {held:.0f} s old without a thaw, but writes work; not alerting\n")
        last = state["last_freeze"]
        if last and state["seen"] >= 6 and now - last > QUIET_AFTER_S and not state["quiet_alerted"]:
            notify.alert("freeze-cadence", "system", "info", "Freezes Stopped", "None for 30 minutes. Usually one every 5.")
            state["quiet_alerted"] = True


def format_stats(rows, title):
    s = summarize(rows)
    if not s:
        return f"{title}: no data"
    parts = [f"{title}: {s['count']} freezes, median {s['median_ms']:.0f} ms, p95 {s['p95_ms']:.0f} ms, max {s['max_ms']:.0f} ms"]
    if "probe_median_ms" in s:
        parts.append(f"write stall median {s['probe_median_ms']:.0f} ms, max {s['probe_max_ms']:.0f} ms")
    if "gap_median_s" in s:
        parts.append(f"interval median {s['gap_median_s']:.0f} s (min {s['gap_min_s']:.0f}, max {s['gap_max_s']:.0f})")
    return "; ".join(parts)


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    cmd = argv[0] if argv else "stats"
    if cmd == "watch":
        watch()
    elif cmd == "backfill":
        print(f"backfilled {backfill(argv[1] if len(argv) > 1 else '-30d')} freeze events")
    elif cmd == "stats":
        hours = float(argv[1]) if len(argv) > 1 else 24.0
        rows = read_rows(since_ts=time.time() - hours * 3600)
        print(format_stats(rows, f"last {hours:g} h"))
        for h, v in by_hour(rows).items():
            print(f"  {h:02d}:00 UTC  n={v['count']:3d}  median {v['median_ms']:.0f} ms  max {v['max_ms']:.0f} ms")
    else:
        print("usage: vpsmon-freeze [stats [hours] | watch | backfill [since]]", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
