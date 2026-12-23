"""Daily health digest: resource usage, trends, freeze statistics, security summary and anomaly flags."""
import csv
import datetime as dt
import glob
import json
import os
import re
import statistics
import subprocess
import sys
import time
import urllib.request

from vpsmon import freeze, notify, security



def run(cmd, timeout=30):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def simulated_upgrade():
    """The output lines of a simulated upgrade, or None when apt-get fails (broken dependencies, for example): that is not the same as nothing to update."""
    try:
        done = subprocess.run(["apt-get", "-s", "upgrade"], capture_output=True, text=True, timeout=30)
    except Exception:
        return None
    return done.stdout.splitlines() if done.returncode == 0 else None


def read_probe(path, timestamp_column="ts_utc", since=0.0):
    """Rows of a probe CSV (a file written by some measurement job) newer than `since`: [(epoch, row)]. A missing file means no rows."""
    rows = []
    try:
        with open(path, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                try:
                    ts = dt.datetime.strptime(r[timestamp_column], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
                except (ValueError, KeyError):
                    continue
                if ts >= since:
                    rows.append((ts, r))
    except FileNotFoundError:
        pass
    return rows


def col(rows, name):
    out = []
    for _, r in rows:
        try:
            out.append(float(r[name]))
        except (KeyError, ValueError, TypeError):
            pass
    return out


def trend(recent, baseline, better):
    """Percent change of the recent median against the baseline median, plus whether it is a regression (>10% worse)."""
    if not recent or not baseline:
        return None
    r, b = statistics.median(recent), statistics.median(baseline)
    if b == 0:
        return None
    pct = (r - b) / b * 100.0
    worse = pct < -10 if better == "higher" else pct > 10
    return pct, worse


def parse_sadf_cpu(text, since):
    """Parse `sadf -d ... -- -u` output into (avg_steal, max_steal, avg_busy)."""
    steals, busy = [], []
    for line in text.splitlines():
        p = line.split(";")
        if len(p) < 10 or p[0] == "# hostname":
            continue
        try:
            ts = dt.datetime.strptime(p[2], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=dt.timezone.utc).timestamp()
            if ts >= since:
                steals.append(float(p[8]))
                busy.append(100.0 - float(p[9]))
        except (ValueError, IndexError):
            continue
    if not steals:
        return None
    return sum(steals) / len(steals), max(steals), sum(busy) / len(busy)


def cpu_section(now):
    files = sorted(glob.glob("/var/log/sysstat/sa[0-9][0-9]"), key=os.path.getmtime)[-2:]
    text = "".join(run(["sadf", "-d", f, "--", "-u"]) for f in files)
    return parse_sadf_cpu(text, now - 86400)


def psi(name):
    try:
        for line in open(f"/proc/pressure/{name}"):
            if line.startswith("some"):
                d = dict(x.split("=") for x in line.split()[1:])
                return float(d["avg60"]), float(d["avg300"])
    except OSError:
        pass
    return None


def meminfo():
    d = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":")
        d[k] = int(v.split()[0]) / 1024.0
    return d


def netdata_alarms():
    try:
        with urllib.request.urlopen("http://127.0.0.1:19999/api/v1/alarms?active", timeout=5) as r:
            data = json.load(r)
        return [(a.get("name"), a.get("status")) for a in data.get("alarms", {}).values()]
    except Exception:
        return None


# Netdata alarms that are expected and already reported another way: the reboot detection alarm follows every planned reboot,
# and the boot notice (vpsmon-boot) already says the server restarted, so it must not turn the digest yellow.
IGNORED_ALARMS = {"system_reboot_detection"}


def relevant_alarms(alarms):
    """Active Netdata alarms worth showing under Needs Attention."""
    return [(n, st) for n, st in (alarms or []) if n not in IGNORED_ALARMS]


def fmt_ms(value):
    return f"{value / 1000:.1f} s" if value >= 1000 else f"{value:.0f} ms"


def fmt_gb(bytes_):
    return f"{bytes_ / 1024 ** 3:.1f}"


# Anchored at the start of the line, and the source is the LAST " from <address>": a user name is chosen by whoever connects and can hold spaces and text that
# looks like another log line, which must neither add to the counts nor make an outside attempt look like it came from inside the tunnel.
SSH_FAIL = re.compile(r"(Failed (?:publickey|password) for|Invalid user|User .+ from \S+ not allowed because)")
SSH_OWN_CHECK = re.compile(r"Invalid user  from (?:127\.\S+|::1) port ")  # an empty name from the host itself: the verification asking sshd what it offers
SSH_SRC = re.compile(r"\bfrom (\S+)")
SSH_ACCEPTED = re.compile(r"^Accepted publickey for (\S+) from", re.M)


def ssh_failures(journal_text, tunnel_prefix="", allowed_sources=()):
    """Count failed or refused SSH attempts and how many came from outside the admin tunnel: (total, outside)."""
    total = outside = 0
    for line in journal_text.splitlines():
        if not SSH_FAIL.match(line) or SSH_OWN_CHECK.match(line):
            continue
        total += 1
        found = SSH_SRC.findall(line)
        src = found[-1] if found else ""
        inside = src in allowed_sources or (bool(tunnel_prefix) and src.startswith(tunnel_prefix))
        if not inside:
            outside += 1
    return total, outside


def updates_summary(apt_lines, reboot_pkgs=None, reboot_required=False):
    """Return (text, pending, security, reboot_text). `apt_lines` is the output of a simulated upgrade (its 'Inst ...' lines count), None when it failed."""
    inst = [l for l in apt_lines or [] if l.startswith("Inst ")]
    security = sum(1 for l in inst if "-security" in l)
    if apt_lines is None:
        text = "unknown"
    elif not inst:
        text = "none pending"
    else:
        text = f"{len(inst)} pending" + (f" ({security} security)" if security else "")
    if reboot_required:
        kernel = any(p.startswith("linux-image") or p.startswith("linux-base") for p in (reboot_pkgs or []))
        reboot = "reboot needed" + (" (kernel)" if kernel else "")
    else:
        reboot = "no reboot needed"
    return text, len(inst), security, reboot


def change_summary(report_lines, labels, exclude=("user_exec", "(none)", "modules"), top=5):
    """Group an `aureport -k --summary` listing by category: [(label, count)] biggest first, plus how many categories were left out."""
    counts = []
    for line in report_lines:
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1] not in exclude:
            counts.append((labels.get(parts[1], parts[1]), int(parts[0])))
    counts.sort(key=lambda x: (-x[1], x[0]))
    return counts[:top], max(0, len(counts) - top)


def parse_iso(text):
    """Epoch seconds for an ISO time like 2026-12-09T13:00:00Z, or None."""
    if not text:
        return None
    try:
        return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
    except ValueError:
        return None


def probe_summary(probe, now):
    """Regression flags and an optional network field for one configured probe CSV.
    probe = {csv, timestamp_column, trends: [{column, label, better: higher|lower}], network: {column, loss_column, target}}"""
    column = probe.get("timestamp_column", "ts_utc")
    day = read_probe(probe["csv"], column, now - 86400)
    week = read_probe(probe["csv"], column, now - 8 * 86400)
    base = [x for x in week if x[0] < now - 86400]
    flags = []
    for t in probe.get("trends", []):
        result = trend(col(day, t["column"]), col(base, t["column"]), t.get("better", "higher"))
        if result and result[1]:
            flags.append(f"{t.get('label', t['column'])} is {abs(result[0]):.0f}% worse than last week")
    field = None
    net = probe.get("network")
    if net:
        pings = col(day, net["column"])
        if pings:
            lossy = sum(1 for x in col(day, net.get("loss_column", "")) if x > 0) if net.get("loss_column") else 0
            target = f" to {net['target']}" if net.get("target") else ""
            field = ("Network (24h)", f"{statistics.median(pings):.1f} ms{target}\n" + (f"{lossy} lossy checks" if lossy else "no loss"), True)
    return flags, field


def build():
    """Return (flags, fields). Flags are findings that need attention; fields are short facts, three per row in Discord."""
    now = time.time()
    cfg = security.load_config()
    flags, fields = [], []
    up = float(open("/proc/uptime").read().split()[0])
    fields.append(("Uptime", notify.humanize(up), True))
    cpu = cpu_section(now)
    if cpu:
        avg_s, max_s, busy = cpu
        fields.append(("CPU (24h Avg)", f"{busy:.0f}% busy\n{avg_s:.2f}% steal", True))
        if max_s > 2.0 or avg_s > 0.5:
            flags.append(f"CPU steal is high (avg {avg_s:.2f}%, max {max_s:.2f}%)")
    m = meminfo()
    total_b = m["MemTotal"] * 1024 ** 2
    used_b = (m["MemTotal"] - m["MemAvailable"]) * 1024 ** 2
    used_pct = used_b / total_b * 100
    swap_used = m["SwapTotal"] - m["SwapFree"]
    fields.append(("Memory", f"{used_pct:.0f}% used\n{fmt_gb(used_b)} / {fmt_gb(total_b)} GB" + (f"\n{swap_used:.0f} MB swap" if swap_used >= 1 else ""), True))
    if used_pct > 85:
        flags.append(f"Memory is {used_pct:.0f}% used")
    if swap_used > 500:
        flags.append(f"Swap is in use ({swap_used:.0f} MB)")
    st = os.statvfs("/")
    total_d = st.f_blocks * st.f_frsize
    used_d = (st.f_blocks - st.f_bfree) * st.f_frsize
    used = used_d / (used_d + st.f_bavail * st.f_frsize) * 100
    fields.append(("Disk", f"{used:.0f}% used\n{fmt_gb(used_d)} / {fmt_gb(total_d)} GB", True))
    if used > 80:
        flags.append(f"Disk is {used:.0f}% full")
    for probe in cfg.get("digest_probes", []):  # optional measurement CSVs named in the security configuration
        probe_flags, probe_field = probe_summary(probe, now)
        flags.extend(probe_flags)
        if probe_field:
            fields.append(probe_field)
    rows = freeze.read_rows(since_ts=now - 86400)
    fs = freeze.summarize(rows)
    if fs:
        fields.append(("Freezes (24h)", f"{fs['count']} total\nmedian {fmt_ms(fs['median_ms'])} · p95 {fmt_ms(fs['p95_ms'])}\nmax {fmt_ms(fs['max_ms'])}", True))
        if fs["max_ms"] > 3000 or fs["p95_ms"] > 500:
            flags.append(f"Freezes are longer than usual (worst {fmt_ms(fs['max_ms'])})")
    lags = freeze.read_lag(since_ts=now - 86400)
    if not os.path.exists(freeze.LAG_CSV) and not os.path.exists(freeze.CSV_PATH):
        pass  # the freeze monitor is not installed on this host
    elif lags:
        fields.append(("Journal Delays (24h)", f"{len(lags)} late\nworst {fmt_ms(max(x[2] for x in lags) * 1000)}", True))
    else:
        fields.append(("Journal Delays (24h)", "none over 2 s", True))
    names = cfg.get("peer_names", {})
    peers = []
    for line in run(["wg", "show", cfg.get("tunnel_iface", "wg0"), "dump"]).splitlines()[1:]:
        p = line.split("\t")
        if len(p) >= 8:
            octet = p[3].split("/")[0].rsplit(".", 1)[-1]
            seen = "never" if p[4] == "0" else notify.when(int(p[4]))
            peers.append(f"{names.get(octet, 'Peer ' + octet)}: {seen}")
    if peers:
        fields.append(("Tunnel (Last Handshake)", "\n".join(peers), True))  # informational only: an idle phone tunnel is normal
    apt = simulated_upgrade()
    pkgs = []
    if os.path.exists("/run/reboot-required.pkgs"):
        pkgs = open("/run/reboot-required.pkgs").read().split()
    reboot = os.path.exists("/run/reboot-required")
    text, pending, sec, reboot_text = updates_summary(apt, pkgs, reboot)
    fields.append(("Updates", f"{text}\n{reboot_text}", True))
    if reboot:
        flags.append("A reboot is needed to finish updates")
    failed = [x.split()[1] if len(x.split()) > 1 else x for x in run(["systemctl", "--failed", "--no-legend", "--plain"]).splitlines() if x.strip()]
    if failed:
        flags.append("Failed services: " + ", ".join(failed[:5]))
    alarms = relevant_alarms(netdata_alarms())
    if alarms:
        flags.append("Active alarms: " + ", ".join(f"{n} ({s})" for n, s in alarms[:5]))
    j = run(["journalctl", "-u", "ssh.service", "--since", "-24h", "-o", "cat", "--no-pager"])
    admins = set(cfg["admin_users"])
    users = [mm.group(1) for mm in SSH_ACCEPTED.finditer(j)]
    admin_n, agent_n = sum(1 for u in users if u in admins), sum(1 for u in users if u not in admins)
    bad, outside_all = ssh_failures(j, cfg.get("tunnel_prefix", ""), cfg.get("allowed_sources", []))
    inside = bad - outside_all
    # Attempts from outside the tunnel only count as a finding after public SSH was closed (setting public_ssh_closed_at, ISO time);
    # earlier ones are history and stay in the total only.
    j_after = j
    closed = parse_iso(cfg.get("public_ssh_closed_at"))
    if closed and closed > now - 86400:
        j_after = run(["journalctl", "-u", "ssh.service", "--since", f"@{int(closed)}", "-o", "cat", "--no-pager"])
    _, outside = ssh_failures(j_after, cfg.get("tunnel_prefix", ""), cfg.get("allowed_sources", []))
    bans = len(security.BAN.findall(run(["journalctl", "-u", "fail2ban.service", "--since", "-24h", "-o", "cat", "--no-pager"])))
    fields.append(("SSH Sessions (24h)", f"{admin_n} admin\n{agent_n} agent", True))
    fields.append(("Failed SSH (24h)", str(bad) + (f"\n{outside} from outside" if outside else ""), True))
    fields.append(("Bans (24h)", str(bans), True))
    since = time.strftime("%x %X", time.gmtime(now - 86400))
    top, more = change_summary(run(["aureport", "--input-logs", "-k", "--summary", "-ts", *since.split(" ")]).splitlines(), security.KEY_LABELS)
    if top:
        fields.append(("Changes (24h)", "\n".join(f"{label} ×{n}" for label, n in top) + (f"\n+{more} more" if more else ""), False))
    # Failures from known accounts inside the tunnel (typos, our own tests) are shown as statistics only.
    if outside:
        flags.append(f"{outside} failed SSH attempt(s) from outside the tunnel")
    if inside >= 10:
        flags.append(f"{inside} failed SSH attempts inside the tunnel")
    if bans:
        flags.append(f"{bans} fail2ban ban(s)")
    return flags, fields


def main(argv=None):
    if not notify.configured("digest"):  # says so in the log; a channel that was not set up is not a failure, one with a link that cannot be used is
        return 1 if notify.CHANNELS["digest"] in notify._REFUSED_TOLD else 0
    flags, fields = build()
    sev = "warning" if flags else "ok"
    desc = ("**Needs Attention**\n" + "\n".join(f"• {f}" for f in flags)) if flags else "All normal."
    ok = notify.send("digest", sev, "Daily Digest", desc, fields, keep=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
