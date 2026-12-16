"""Discord notifications for the VPS: embeds, severity colours, de-duplication, cooldowns, recovery messages.

Standard library only. Webhook URLs come from a root-only file (never from a command line, because auditd records
command-line arguments) and the webhook's own name and avatar are never overridden.
"""
import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request

try:  # file locking exists on Linux (production); skipped on Windows so the module can be unit-tested there
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

WEBHOOK_FILE = os.environ.get("VPSMON_WEBHOOKS", "/etc/vpsmon/webhooks.env")
STATE_FILE = os.environ.get("VPSMON_STATE", "/var/lib/vpsmon/state.json")
CHANNELS = {"uptime": "VPS_UPTIME", "system": "VPS_SYSTEM", "security": "VPS_SECURITY", "digest": "VPS_DIGEST"}
COLORS = {"test": 0x9B59B6, "info": 0x3498DB, "ok": 0x2ECC71, "warning": 0xF1C40F, "critical": 0xE74C3C}
# Plain emoji only: the old info sign (U+2139) renders as a boxed, upside-down looking glyph in Discord.
ICONS = {"test": "\U0001F9EA", "info": "\U0001F535", "ok": "✅", "warning": "⚠️", "critical": "\U0001F6A8"}
LIMITS = {"title": 256, "description": 4000, "field_name": 256, "field_value": 1000, "fields": 25}
SMALL_WORDS = {"a", "an", "and", "as", "at", "but", "by", "for", "in", "of", "on", "or", "the", "to", "vs"}


def title_case(text):
    """Title Case with small words in lowercase. Words that already carry meaning in their spelling (acronyms, product names,
    paths, identifiers with dots, digits or underscores) are left alone."""
    out, first = [], True
    for word in str(text).split(" "):
        keep = any(c.isupper() for c in word[1:]) or any(c in "_./-@#0123456789" for c in word)
        if keep or not word:
            out.append(word)
        elif word.lower() in SMALL_WORDS and not first:
            out.append(word.lower())
        else:
            out.append(word[:1].upper() + word[1:])
        first = word.endswith(":")
    return " ".join(out)


def when(ts, style="R"):
    """Discord timestamp markup: shown in each viewer's own time zone and language ('R' = relative, 'f' = date and time, 't' = time)."""
    return f"<t:{int(ts)}:{style}>"


def now():
    return time.time()


def load_webhooks(path=None):
    """Webhook URLs by channel variable. A missing file is a normal state (notifications are set up later), not an error."""
    hooks = {}
    try:
        with open(path or WEBHOOK_FILE, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    name, value = line.split("=", 1)
                    hooks[name.strip()] = value.strip()
    except FileNotFoundError:
        pass
    return hooks


_UNCONFIGURED_TOLD = set()


def configured(channel, hooks=None, quiet=False):
    """True when the channel has a webhook. When it has none, say so once per process (not on every event; never when `quiet`) and return False:
    notifications are optional, can be set up later, and an unconfigured channel must neither fail nor fill the journal."""
    hooks = hooks if hooks is not None else load_webhooks()
    if hooks.get(CHANNELS[channel]):
        return True
    if not quiet and channel not in _UNCONFIGURED_TOLD:
        _UNCONFIGURED_TOLD.add(channel)
        sys.stderr.write(f"vpsmon: notifications for channel {channel} are not configured; add the webhook to {WEBHOOK_FILE} when you want them\n")
    return False


def _clip(text, limit):
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def plain(text, limit=64):
    """Text that somebody else chose (a user name sent to sshd, an address) made safe to show in Discord: control characters become spaces, it is cut to
    `limit` characters and shown as inline code, where Discord makes no link, mention or formatting out of it."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(text)).replace("`", "'").strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return f"`{text or '-'}`"


def build_embed(severity, title, description="", fields=None, ts=None, footer=None):
    """Build one Discord embed. `fields` is a list of (name, value) or (name, value, inline)."""
    if severity not in COLORS:
        raise ValueError(f"unknown severity {severity!r}")
    # No footer by default: the webhook's name already says where this comes from, and host names or addresses never go to Discord.
    # The embed timestamp is rendered by Discord in the viewer's own time zone.
    embed = {
        "title": _clip(f"{ICONS[severity]} {title_case(title)}", LIMITS["title"]),
        "color": COLORS[severity],
        "timestamp": dt.datetime.fromtimestamp(ts if ts is not None else now(), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    }
    if footer:
        embed["footer"] = {"text": footer}
    if description:
        embed["description"] = _clip(description, LIMITS["description"])
    out = []
    for item in (fields or [])[: LIMITS["fields"]]:
        name, value = item[0], item[1]
        inline = item[2] if len(item) > 2 else True
        out.append({"name": _clip(title_case(name), LIMITS["field_name"]), "value": _clip(value if str(value) else "-", LIMITS["field_value"]), "inline": bool(inline)})
    if out:
        embed["fields"] = out
    return embed


def post(url, payload, retries=3, timeout=10):
    """POST a payload; honour Discord rate limits. Returns (ok, status)."""
    data = json.dumps(payload).encode()
    status = 0
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "vpsmon/1.0"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return True, resp.status
        except urllib.error.HTTPError as exc:
            status = exc.code
            if exc.code == 429:
                try:
                    wait = float(json.loads(exc.read().decode()).get("retry_after", 1))
                except Exception:
                    wait = 1.0
                time.sleep(min(wait, 10))
                continue
            if 500 <= exc.code < 600:
                time.sleep(2 * (attempt + 1))
                continue
            return False, exc.code
        except (urllib.error.URLError, TimeoutError, OSError):
            status = -1
            time.sleep(2 * (attempt + 1))
    return False, status


POST = post  # replaced in tests


EVENT_KEEP = 7 * 86400  # a cooldown record older than this can no longer suppress anything (the longest cooldown is six hours)
EVENT_MAX = 500         # hard cap, so a key that follows outside input can never grow the state file without limit


def prune_events(events, current):
    """Forget old cooldown records, and the oldest ones beyond EVENT_MAX."""
    for key in [k for k, e in events.items() if current - e.get("last", 0) > EVENT_KEEP]:
        del events[key]
    if len(events) > EVENT_MAX:
        for key in sorted(events, key=lambda k: events[k].get("last", 0))[: len(events) - EVENT_MAX]:
            del events[key]


class State:
    """Small JSON state file with an exclusive lock, shared by all monitors."""

    def __init__(self, path=None):
        self.path = path or STATE_FILE

    def update(self, fn):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path + ".lock", "w") as lock:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                with open(self.path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (FileNotFoundError, ValueError):
                data = {}
            result = fn(data)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            os.replace(tmp, self.path)
            return result


def send(channel, severity, title, description="", fields=None, ts=None, hooks=None):
    hooks = hooks if hooks is not None else load_webhooks()
    if not configured(channel, hooks):
        return False
    url = hooks[CHANNELS[channel]]
    ok, status = POST(url, {"embeds": [build_embed(severity, title, description, fields, ts)]})
    if not ok:
        sys.stderr.write(f"vpsmon: delivery to {channel} failed (status {status})\n")
    return ok


def notify(channel, severity, title, description="", fields=None, key=None, cooldown=0, state=None, hooks=None):
    """Send an event. With `key` and `cooldown`, repeats inside the cooldown are suppressed and counted."""
    hooks = hooks if hooks is not None else load_webhooks()
    if not configured(channel, hooks):
        return False  # nothing is recorded, so an event that happens before the webhook exists does not count as announced
    state = state or State()
    if key and cooldown:
        def check(data):
            events = data.setdefault("events", {})
            prune_events(events, now())
            entry = events.get(key)
            if entry and now() - entry["last"] < cooldown:
                entry["suppressed"] = entry.get("suppressed", 0) + 1
                return None
            return entry.get("suppressed", 0) if entry else 0
        suppressed = state.update(check)
        if suppressed is None:
            return False
        if suppressed:
            fields = list(fields or []) + [("Repeats", f"{suppressed} suppressed", True)]
    ok = send(channel, severity, title, description, fields, hooks=hooks)
    if key and cooldown and ok:
        state.update(lambda data: data.setdefault("events", {}).__setitem__(key, {"last": now(), "suppressed": 0}))
    return ok


def alert(key, channel, severity, title, description="", fields=None, renotify=0, state=None, hooks=None):
    """Raise a stateful problem once; optionally remind every `renotify` seconds while it persists."""
    hooks = hooks if hooks is not None else load_webhooks()
    if not configured(channel, hooks):
        return False  # nothing is recorded: once a webhook exists, a problem that is still there is announced
    state = state or State()

    def check(data):
        entry = data.setdefault("problems", {}).get(key)
        if entry is None:
            data["problems"][key] = {"since": now(), "last": now(), "sev": severity}
            return "new"
        if entry.get("sev") != severity:  # escalation or de-escalation: always tell
            entry["sev"], entry["last"] = severity, now()
            return "change"
        if renotify and now() - entry["last"] >= renotify:
            entry["last"] = now()
            return "remind"
        return None
    verdict = state.update(check)
    if not verdict:
        return False
    if verdict == "remind":
        title = f"{title} (Ongoing)"
    ok = send(channel, severity, title, description, fields, hooks=hooks)
    if not ok:
        # Delivery failed (webhook unreachable, DNS, TLS, an outage): do not remember the problem as announced, or a critical alert with no reminder interval
        # would stay silent forever. The next check raises it again.
        def forget(data):
            entry = data.setdefault("problems", {}).get(key)
            if entry is None:
                return
            if verdict == "new":
                del data["problems"][key]
            elif verdict == "change":
                entry["sev"] = ""  # differs from any severity, so the next check counts as a change and tells again
            else:
                entry["last"] = 0  # a reminder is due again on the next check
        state.update(forget)
    return ok


def humanize(seconds):
    seconds = int(seconds)
    parts = []
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if seconds >= size or (unit == "s" and not parts):
            parts.append(f"{seconds // size}{unit}")
            seconds %= size
    return " ".join(parts[:2])


def resolve(key, channel, title, description="", fields=None, state=None, hooks=None):
    """Send a recovery message (with the outage duration) if the problem was active."""
    hooks = hooks if hooks is not None else load_webhooks()
    if not configured(channel, hooks):
        return False
    state = state or State()

    def check(data):
        return data.setdefault("problems", {}).pop(key, None)
    entry = state.update(check)
    if entry is None:
        return False
    duration = now() - entry["since"]
    ok = send(channel, "ok", title, description, list(fields or []) + [("Duration", humanize(duration), True)], hooks=hooks)
    if not ok:
        # The recovery message was not delivered: keep the problem on record so that the next check announces the recovery (with the full duration) instead of losing it.
        state.update(lambda data: data.setdefault("problems", {}).__setitem__(key, entry))
    return ok


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vpsmon-notify", description="Send a Discord notification")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send")
    s.add_argument("--channel", required=True, choices=CHANNELS)
    s.add_argument("--severity", default="info", choices=COLORS)
    s.add_argument("--title", required=True)
    s.add_argument("--desc", default="")
    s.add_argument("--field", action="append", default=[], help="Name=Value")
    s.add_argument("--key")
    s.add_argument("--cooldown", type=int, default=0)
    r = sub.add_parser("resolve")
    r.add_argument("--channel", required=True, choices=CHANNELS)
    r.add_argument("--key", required=True)
    r.add_argument("--title", required=True)
    a = sub.add_parser("alert", help="stateful problem: sent once, again on severity change or after --renotify seconds")
    a.add_argument("--channel", required=True, choices=CHANNELS)
    a.add_argument("--severity", default="warning", choices=("warning", "critical", "info"))
    a.add_argument("--title", required=True)
    a.add_argument("--desc", default="")
    a.add_argument("--field", action="append", default=[], help="Name=Value")
    a.add_argument("--key", required=True)
    a.add_argument("--renotify", type=int, default=21600)
    sub.add_parser("test")
    args = parser.parse_args(argv)
    if args.cmd == "alert":
        fields = [tuple(f.split("=", 1)) for f in args.field if "=" in f]
        alert(args.key, args.channel, args.severity, args.title, args.desc, fields, renotify=args.renotify)
        return 0
    if args.cmd == "test":
        ok = True
        for channel in CHANNELS:
            ok &= send(channel, "test", "Test Message", "Pipeline check, no action needed.")
        return 0 if ok else 1
    if args.cmd == "resolve":
        resolve(args.key, args.channel, args.title)
        return 0
    fields = [tuple(f.split("=", 1)) for f in args.field if "=" in f]
    ok = notify(args.channel, args.severity, args.title, args.desc, fields, key=args.key, cooldown=args.cooldown)
    return 0 if ok or args.key else 1


if __name__ == "__main__":
    sys.exit(main())
