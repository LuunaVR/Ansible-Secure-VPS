"""Security event watcher: actionable access and configuration events, no routine command spam.

Reads the systemd journal (sshd, sudo, su, fail2ban, agent-access) and the audit log (changes to watched files), applies a
small policy (cooldowns, coalescing, expected users and sources from /etc/vpsmon/security.json) and reports through notify.
Command lines are never forwarded.
"""
import json
import os
import re
import select
import subprocess
import sys
import threading
import time

from vpsmon import notify

CONFIG_PATH = os.environ.get("VPSMON_SECURITY_CONFIG", "/etc/vpsmon/security.json")
AUDIT_LOG = os.environ.get("VPSMON_AUDIT_LOG", "/var/log/audit/audit.log")

HIGH_KEYS = {"sshd", "ssh_keys", "sudoers", "identity", "pam", "wireguard"}
INFO_KEYS = {"firewall", "fail2ban", "audit_config", "cron", "systemd_units", "local_admin_tools", "modules"}
KEY_LABELS = {
    "sshd": "SSH Config", "ssh_keys": "SSH Keys", "sudoers": "Sudo Rules", "identity": "Accounts", "pam": "PAM Config",
    "wireguard": "WireGuard Config", "firewall": "Firewall Config", "fail2ban": "Fail2ban Config", "audit_config": "Audit Config",
    "cron": "Scheduled Jobs", "systemd_units": "Services", "local_admin_tools": "Admin Tools", "modules": "Kernel Modules",
}
# Paths that are working files of tools (Ansible, temp dirs), not real configuration
NOISE_PREFIXES = ("/root/.ansible/", "/tmp/", "/var/tmp/", "/run/", "/proc/", "/dev/")
MAX_FILES = 6
IGNORED_EXE = {"/usr/sbin/auditctl", "/usr/sbin/augenrules", "/usr/sbin/auditd"}
# Every pattern is anchored at the start of the message (used with .match). A user name is chosen by whoever connects: it can hold spaces and look like another
# log line ("x Accepted publickey for admin from ..."), so text inside a message must never decide what kind of message it is. Where a name can hold spaces,
# the greedy group takes everything up to the LAST " from <address>", which is the part sshd wrote itself.
SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+")
SSH_BAD_KEY = re.compile(r"Failed (publickey|password) for (?:invalid user )?(.+) from (\S+)")
SSH_BAD_USER = re.compile(r"(?:Invalid user (.+) from (\S+)|User (.+) from (\S+) not allowed)")
SSH_PREAUTH = re.compile(r"(?:error: )?(Connection closed by authenticating user|Disconnected from authenticating user|maximum authentication attempts exceeded) (\S+) (\S+)")
SU_OK = re.compile(r"\(to (\S+)\) (\S+) on")
AUTH_FAIL = re.compile(r"authentication failure|incorrect password|FAILED SU|NOT in sudoers|not in the sudoers|command not allowed", re.I)
BAN = re.compile(r"\] Ban (\S+)")  # not "Restore Ban": fail2ban writes that for every old ban whenever it starts


def load_config(path=None):
    try:
        with open(path or CONFIG_PATH, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (FileNotFoundError, ValueError):
        cfg = {}
    cfg.setdefault("admin_users", [])
    cfg.setdefault("agent_users", [])
    cfg.setdefault("allowed_sources", [])
    cfg.setdefault("expected_public_listeners", [])
    cfg.setdefault("expected_tunnel_listeners", [])
    cfg.setdefault("expected_udp_programs", [])
    cfg.setdefault("tunnel_prefix", "")
    cfg.setdefault("tunnel_iface", "wg0")
    cfg.setdefault("services", ["auditd", "fail2ban", "ufw", "ssh.socket"])
    return cfg


def event(channel, severity, title, desc="", fields=None, key=None, cooldown=0):
    return {"channel": channel, "severity": severity, "title": title, "desc": desc, "fields": fields or [], "key": key, "cooldown": cooldown}


def bucket(user, cfg):
    """The cooldown group of a failed login: one per configured account, and ONE shared by every other name, so an attacker who tries many different names
    cannot make many messages or many state entries."""
    return user if user in cfg["admin_users"] or user in cfg["agent_users"] else "other"


def classify_ssh(msg, cfg, window):
    """Return a list of events for one sshd log line. `window` is a dict used to count pre-auth failures. Names and addresses are shown as inline code."""
    shown = notify.plain
    m = SSH_OK.match(msg)
    if m:
        method, user, ip = m.groups()
        known_user = user in cfg["admin_users"] or user in cfg["agent_users"]
        known_src = not cfg["allowed_sources"] or ip in cfg["allowed_sources"]
        if not known_user or not known_src:
            return [event("security", "critical", "Unexpected SSH Login", f"{shown(user)} logged in with {shown(method)}.", [("User", shown(user)), ("Source", shown(ip))])]
        if user in cfg["admin_users"]:
            return [event("security", "info", "Admin Login", "", [("User", shown(user))], "ssh-admin", 1800)]
        return [event("security", "info", "Agent Session", "", [("User", shown(user))], "ssh-agent", 21600)]
    m = SSH_BAD_KEY.match(msg)
    if m:
        method, user, ip = m.groups()
        return [event("security", "warning", "SSH Login Failed", "", [("User", shown(user)), ("Method", method), ("Source", shown(ip))], f"ssh-fail-{bucket(user, cfg)}", 600)]
    m = SSH_BAD_USER.match(msg)
    if m:
        user = m.group(1) or m.group(3)
        ip = m.group(2) or m.group(4)
        return [event("security", "warning", "SSH Login Refused", "", [("User", shown(user)), ("Source", shown(ip))], f"ssh-refused-{bucket(user, cfg)}", 600)]
    m = SSH_PREAUTH.match(msg)
    if m:
        t = time.time()
        window["pre"] = [x for x in window.get("pre", []) if t - x < 600] + [t]
        if len(window["pre"]) >= 3:
            n = len(window["pre"])
            window["pre"] = []
            return [event("security", "warning", "Repeated Aborted Connections", f"{n} in 10 minutes.", [("User", shown(m.group(2))), ("Source", shown(m.group(3)))], "ssh-preauth", 1800)]
    return []


def classify_sudo_su(ident, msg):
    msg = msg.split("COMMAND=", 1)[0]  # the command line is the user's own text ("grep 'authentication failure' ...") and says nothing about the result
    if AUTH_FAIL.search(msg):
        return [event("security", "warning", f"{'Sudo' if ident == 'sudo' else 'Su'} Failed", "", [], f"{ident}-fail", 300)]
    if ident != "sudo":
        m = SU_OK.search(msg)
        if m:
            return [event("security", "info", "Su Used", "", [("By", notify.plain(m.group(2))), ("To", notify.plain(m.group(1)))], "su-ok", 300)]
    return []


def classify_misc(ident, msg, cfg):
    if ident == "agent-access":
        if "revoked" in msg:
            return [event("security", "warning", "Agent Access Revoked", "")]
        if "restored" in msg:
            return [event("security", "info", "Agent Access Restored", "")]
    if ident.startswith("fail2ban"):
        m = BAN.search(msg)
        if m:
            # behind the tunnel nobody else should reach SSH at all; on a server with public SSH bans are routine, and the digest counts them
            severity, cooldown = ("critical", 300) if cfg["tunnel_prefix"] else ("warning", 21600)
            return [event("security", severity, "Address Banned", "", [("Address", notify.plain(m.group(1)))], "f2b-ban", cooldown)]
    return []


def parse_audit_line(line):
    m = re.match(r"type=(\w+) msg=audit\((\d+\.\d+):(\d+)\): (.*)", line)
    if not m:
        return None
    rtype, ts, eid, rest = m.groups()
    return rtype, float(ts), eid, rest


ACTIONS = {"CREATE": "created", "DELETE": "deleted", "NORMAL": "modified"}
ACTION_ORDER = ("created", "modified", "deleted")


def audit_event_summary(records):
    """From the records of one audit event, return (key, actor_uid, exe, paths, actions) or None.
    `actions` maps each path to created, modified or deleted, taken from the PATH record's nametype (a rename is a delete of the old
    name plus a create of the new one). Parent-directory entries and directories touched only as containers are left out."""
    key = uid = exe = None
    success = True
    paths = []
    actions = {}
    for rtype, rest in records:
        if rtype == "SYSCALL":
            k = re.search(r'key="([^"]+)"', rest)
            a = re.search(r"\bauid=(\d+)", rest)
            e = re.search(r'exe="([^"]+)"', rest)
            s_ = re.search(r"success=(\w+)", rest)
            key = k.group(1) if k else None
            uid = int(a.group(1)) if a else None
            exe = e.group(1) if e else None
            success = (s_.group(1) == "yes") if s_ else True
        elif rtype == "PATH":
            n = re.search(r'name="([^"]+)"', rest)
            if not n:
                continue
            nt = re.search(r"\bnametype=(\w+)", rest)
            nametype = nt.group(1) if nt else "UNKNOWN"
            if nametype == "PARENT":
                continue
            mode = re.search(r"\bmode=(\d+)", rest)
            is_dir = bool(mode) and (int(mode.group(1), 8) & 0o170000) == 0o040000
            if is_dir and nametype == "NORMAL":
                continue
            paths.append(n.group(1))
            if nametype in ACTIONS:
                actions.setdefault(n.group(1), set()).add(ACTIONS[nametype])
    if not key or exe in IGNORED_EXE or not success:
        return None
    return key, uid, exe, paths, actions


class Coalescer:
    """Collect configuration-change events per key and release one message after a quiet period."""

    def __init__(self, quiet=90):
        self.quiet = quiet
        self.items = {}

    def add(self, key, actor, exe, paths, now, actions=None):
        e = self.items.setdefault(key, {"actors": set(), "exes": set(), "paths": [], "actions": {}, "count": 0, "last": now})
        for path, acts in (actions or {}).items():
            e["actions"].setdefault(path, set()).update(acts)
        e["actors"].add(actor)
        e["exes"].add(os.path.basename(exe or "?"))
        for p in paths:
            if p not in e["paths"]:
                e["paths"].append(p)
        e["count"] += 1
        e["last"] = now

    def ready(self, now):
        out = []
        for key in [k for k, v in self.items.items() if now - v["last"] >= self.quiet]:
            v = self.items.pop(key)
            files = clean_paths(v["paths"])
            system_only = v["actors"] <= {SYSTEM_ACTOR}
            if key == "modules" and system_only:
                continue  # automatic module loads (firewall, tunnel, drivers) are routine
            if v["paths"] and not files:
                continue  # only tool working files were touched
            sev = "warning" if key in HIGH_KEYS else "info"
            desc = "\n".join(bullet(f, v["actions"].get(f)) for f in files[:MAX_FILES]) + (f"\n• and {len(files) - MAX_FILES} more" if len(files) > MAX_FILES else "")
            fields = [("By", ", ".join(sorted(v["actors"])))]
            tools = sorted(t for t in v["exes"] if t != "?")
            if tools and not system_only:
                fields.append(("Tool", ", ".join(tools[:3])))
            out.append(event("security", sev, f"{KEY_LABELS.get(key, key)} Changed", desc, fields, f"cfg-{key}", 300))
        return out


def bullet(path, actions):
    """One file line: the path and, when the audit record says so, what happened to it."""
    acts = [a for a in ACTION_ORDER if a in (actions or ())]
    return f"• {path}" + (f" ({', '.join(acts)})" if acts else "")


def clean_paths(paths):
    """Keep real configuration paths: drop tool working files, and directory entries that only name the parent of a listed file."""
    kept = [p for p in paths if not p.startswith(NOISE_PREFIXES)]
    return sorted(p for p in dict.fromkeys(kept) if not any(o != p and o.startswith(p.rstrip("/") + "/") for o in kept))


SYSTEM_ACTOR = "system"


def actor_name(uid):
    if uid is None or uid in (4294967295, -1):
        return SYSTEM_ACTOR
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except Exception:
        return f"uid {uid}"


def emit(ev):
    notify.notify(ev["channel"], ev["severity"], ev["title"], ev["desc"], ev["fields"], key=ev["key"], cooldown=ev["cooldown"])


def journal_loop(cfg):
    # journalctl ANDs different fields, so the unit group and the identifier group are joined with "+" (OR) using FIELD=value matches
    cmd = ["journalctl", "-f", "-n", "0", "-o", "json", "--no-pager", "_SYSTEMD_UNIT=ssh.service", "_SYSTEMD_UNIT=fail2ban.service", "+",
           "SYSLOG_IDENTIFIER=sudo", "SYSLOG_IDENTIFIER=su", "SYSLOG_IDENTIFIER=su-l", "SYSLOG_IDENTIFIER=agent-access"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
    window = {}
    for line in proc.stdout:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        msg = str(e.get("MESSAGE", ""))
        ident = str(e.get("SYSLOG_IDENTIFIER", ""))
        unit = str(e.get("_SYSTEMD_UNIT", ""))
        events = []
        if ident.startswith("sshd") or unit == "ssh.service":
            events = classify_ssh(msg, cfg, window)
        elif ident in ("sudo", "su", "su-l"):
            events = classify_sudo_su(ident, msg)
        else:
            events = classify_misc(ident, msg, cfg)
        for ev in events:
            emit(ev)
    raise SystemExit("journal follower ended")


def audit_loop(cfg):
    coalescer = Coalescer()
    pending = {}
    last_flush = time.time()

    def open_log(seek_end):
        f = open(AUDIT_LOG, encoding="utf-8", errors="replace")
        if seek_end:
            f.seek(0, os.SEEK_END)
        return f, os.fstat(f.fileno()).st_ino
    seek_end = True
    while True:  # a missing log (auditd is broken, for example) must not stop the other monitors; the service check reports auditd itself
        try:
            fh, inode = open_log(seek_end)
            break
        except FileNotFoundError:
            seek_end = False  # a file that appears later holds only new events
            time.sleep(5.0)
    while True:
        line = fh.readline()
        now = time.time()
        if line:
            p = parse_audit_line(line)
            if p:
                rtype, ts, eid, rest = p
                pending.setdefault(eid, {"ts": now, "recs": []})["recs"].append((rtype, rest))
        else:
            time.sleep(1.0)
            try:
                if os.stat(AUDIT_LOG).st_ino != inode:
                    fh.close()
                    fh, inode = open_log(False)
            except FileNotFoundError:
                pass
        if now - last_flush >= 2.0:
            last_flush = now
            for eid in [k for k, v in pending.items() if now - v["ts"] >= 2.0]:
                summary = audit_event_summary(pending.pop(eid)["recs"])
                if summary and (summary[0] in HIGH_KEYS or summary[0] in INFO_KEYS):
                    key, uid, exe, paths, actions = summary
                    coalescer.add(key, actor_name(uid), exe, paths, now, actions)
            for ev in coalescer.ready(now):
                emit(ev)


# A provider that assigns the address by DHCP leaves the system's DHCP client listening on udp:68. That socket is expected when, and only when, one
# of these clients holds it (ss shows the process name, cut to 15 characters); anything else on udp:68 is still reported.
DHCP_CLIENTS = ("systemd-network", "dhclient", "dhcpcd", "NetworkManager")
_OWNER_RE = re.compile(r'users:\(\("([^"]+)"')


def is_dhcp_client_socket(proto, port, line):
    """True for the system DHCP client's own udp:68 socket."""
    owner = _OWNER_RE.search(line)
    return proto == "udp" and port == "68" and owner is not None and owner.group(1) in DHCP_CLIENTS


# Some programs open UDP sockets on random ports for their own traffic (a game server's Steam library does this at every start). A UDP socket is expected
# when every process that holds it is a declared program AND the socket belongs to that program's account: ss shows the process name cut to 15
# characters and the socket's uid (left out for root, so root is never matched). An account that does not exist matches nothing. A process chooses its own
# name, so the name must not be able to change the answer: the uid is only read after the holder list, and a line with a holder that cannot be parsed (a
# quote in its name) is not expected. The verification script applies the same rule.
_HOLDER_RE = re.compile(r'\("([^"]+)",pid=')
_UID_RE = re.compile(r"\)\) uid:(\d+) ")


def _uid_of(user):
    try:
        import pwd  # Linux only; the watcher runs there
        return pwd.getpwnam(user).pw_uid
    except (ImportError, KeyError):
        return None


def udp_owners(programs, uid_of=_uid_of):
    """The (name as ss shows it, uid) pairs whose UDP sockets are expected, from [{"program": ..., "user": ...}]. Root and unknown accounts are left out."""
    owners = set()
    for entry in programs or []:
        uid = uid_of(entry.get("user", ""))
        if uid:
            owners.add((str(entry.get("program", ""))[:15], uid))
    return owners


def is_expected_udp_socket(proto, line, owners):
    """True for a UDP socket that only declared programs hold, each running as its declared account."""
    if proto != "udp" or not owners:
        return False
    holders = _HOLDER_RE.findall(line)
    uid = _UID_RE.search(line)
    uid = int(uid.group(1)) if uid else 0
    return bool(holders) and len(holders) == line.count(",pid=") and all((name, uid) in owners for name in holders)


def public_listeners(prefix, run=subprocess.run, udp_programs=(), uid_of=_uid_of):
    """Set of 'proto:port' for sockets reachable from outside the VM (not loopback, not the admin tunnel, not the system's DHCP client, not a declared
    program's own UDP sockets)."""
    owners = udp_owners(udp_programs, uid_of)
    out = run(["ss", "-H", "-ltunpe"], capture_output=True, text=True).stdout
    public, tunnel = set(), set()
    for line in out.split("\n"):
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local = parts[0], parts[4]
        addr, _, port = local.rpartition(":")
        addr = addr.strip("[]").split("%")[0]
        addr = re.sub(r"^::ffff:(?=\d+\.)", "", addr)  # an IPv4 address on a dual-stack socket (Java programs, for example)
        if addr.startswith("127.") or addr in ("::1", "") or addr.startswith("fe80"):
            continue
        if is_dhcp_client_socket(proto, port, line) or is_expected_udp_socket(proto, line, owners):
            continue
        item = f"{proto}:{port}"
        (tunnel if prefix and addr.startswith(prefix) else public).add(item)
    return public, tunnel


# sshd runs socket-activated on some images and as a plain service on others: either one satisfies the watch.
SERVICE_ALTERNATIVES = {"ssh.socket": ("ssh.service",), "ssh": ("ssh.socket",)}


UFW_CONF = "/etc/ufw/ufw.conf"


def firewall_active(run=subprocess.run):
    """True when ufw itself says that the firewall is on. Its unit runs once at boot and stays "active" after `ufw disable`, so the unit says nothing."""
    try:
        done = run(["ufw", "status"], capture_output=True, text=True, timeout=30, env=dict(os.environ, LC_ALL="C"))  # LC_ALL: the answer is translated
    except subprocess.TimeoutExpired:  # another ufw command holds the lock, for example while it waits at its "Proceed (y|n)?" question
        try:
            with open(UFW_CONF, encoding="utf-8") as fh:
                return re.search(r"^ENABLED=yes\b", fh.read(), re.M) is not None  # `ufw disable` sets this to no
        except OSError:
            return False
    except OSError:
        return False
    return done.returncode == 0 and "Status: active" in done.stdout


def service_active(name, run=subprocess.run):
    """True when the unit, or one of its documented alternatives, is active (for ufw, when the firewall is on as well)."""
    if name in ("ufw", "ufw.service") and not firewall_active(run):
        return False
    return any(run(["systemctl", "is-active", "--quiet", unit]).returncode == 0 for unit in (name,) + SERVICE_ALTERNATIVES.get(name, ()))


def periodic_loop(cfg):
    while True:
        try:
            for svc in cfg["services"]:
                active = service_active(svc)
                key = f"svc-{svc}"
                if active:
                    notify.resolve(key, "security", f"{svc} is running again")
                else:
                    notify.alert(key, "security", "critical", f"Security service down: {svc}", "A protection layer is not running.", [("Service", svc)], renotify=3600)
            public, tunnel = public_listeners(cfg["tunnel_prefix"], udp_programs=cfg["expected_udp_programs"])
            for label, found, expected in (("public", public, set(cfg["expected_public_listeners"])), ("tunnel", tunnel, set(cfg["expected_tunnel_listeners"]))):
                for item in sorted(found - expected):
                    notify.alert(f"listener-{label}-{item}", "security", "critical" if label == "public" else "warning", f"Unexpected {label} listener {item}", "A service started listening on an address that is not in the approved list.", [("Listener", item)], renotify=3600)
                for item in sorted(expected - found):
                    pass  # a missing expected listener is reported by the service check, not here
                for key in [k for k in list(_active_listener_keys(label)) if k.split("-", 2)[2] not in found]:
                    notify.resolve(key, "security", "Unexpected listener is gone")
        except Exception as exc:  # keep monitoring
            sys.stderr.write(f"vpsmon periodic error: {exc}\n")
        time.sleep(60)


def _active_listener_keys(label):
    st = notify.State()
    problems = st.update(lambda d: dict(d.get("problems", {})))
    return [k for k in problems if k.startswith(f"listener-{label}-")]


def main(argv=None):
    cfg = load_config()
    notify.load_webhooks()  # a link that cannot be used is reported when the watcher starts, not at the first event
    threads = [threading.Thread(target=fn, args=(cfg,), daemon=True) for fn in (journal_loop, audit_loop, periodic_loop)]
    for t in threads:
        t.start()
    while all(t.is_alive() for t in threads):
        time.sleep(5)
    raise SystemExit("a monitor thread stopped")


if __name__ == "__main__":
    sys.exit(main())
