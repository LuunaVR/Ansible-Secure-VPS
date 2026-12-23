"""Discord notifications for the VPS: embeds, severity colours, de-duplication, cooldowns, recovery messages.

Standard library only. Webhook URLs come from a root-only file (never from a command line, because auditd records
command-line arguments) and the webhook's own name and avatar are never overridden.
"""
import argparse
import contextlib
import datetime as dt
import http.client
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request

try:  # file locking exists on Linux (production); skipped on Windows so the module can be unit-tested there
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

WEBHOOK_FILE = os.environ.get("VPSMON_WEBHOOKS", "/etc/vpsmon/webhooks.env")
STATE_FILE = os.environ.get("VPSMON_STATE", "/var/lib/vpsmon/state.json")
SPARE_DIR = os.environ.get("VPSMON_SPARE_DIR", "/run/vpsmon")  # in memory, made by the units: holds the state while the real directory cannot be written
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


# A plain https link: a host name, an optional port and a path without spaces, quotes or line breaks. Anything else is refused before it is used, because the
# standard library puts a link it cannot use into its error message, and a webhook or heartbeat link is a secret.
_LINK = re.compile(r"https://[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*(?::[0-9]{1,5})?(?:[/?][A-Za-z0-9._~:/?#@!$&()*+,;=%-]*)?")
_REFUSED_TOLD = set()


def plain_link(text):
    """True for a link that can be used as it is."""
    return _LINK.fullmatch(text) is not None


def load_webhooks(path=None):
    """Webhook URLs by channel variable. A missing file is a normal state (notifications are set up later), not an error. A value that is not a plain https
    link is left out and reported once per process, never printed."""
    hooks = {}
    try:
        with open(path or WEBHOOK_FILE, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    name, value = (part.strip() for part in line.split("=", 1))
                    if not value or plain_link(value):
                        hooks[name] = value
                    elif name not in _REFUSED_TOLD:
                        _REFUSED_TOLD.add(name)
                        # without a known name the line may be a bare link that holds a "=", so its text is not repeated
                        label = f"the value of {name}" if name in CHANNELS.values() else "a line"
                        sys.stderr.write(f"vpsmon: {label} in {WEBHOOK_FILE} is not a plain https link (no quotes, no spaces) and is ignored\n")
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


UNANSWERED = -2  # the whole message was sent but no answer came back: it may well have arrived


def post(url, payload, retries=3, timeout=10):
    """POST a payload; honour Discord rate limits. Returns (ok, status): the HTTP status, -1 when the message could not be sent, or UNANSWERED (not
    tried again at once, because it may have arrived)."""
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
        except urllib.error.URLError:  # raised for everything that goes wrong before the message is sent: DNS, connection, TLS
            status = -1
            time.sleep(2 * (attempt + 1))
        except (OSError, http.client.HTTPException):
            return False, UNANSWERED
    return False, status


POST = post  # replaced in tests


EVENT_KEEP = 7 * 86400  # a cooldown record older than this can no longer suppress anything (the longest cooldown is six hours)
EVENT_MAX = 500         # hard cap, so a key that follows outside input can never grow the state file without limit


def _age(then):
    """Seconds since `then`. A time in the future (the clock was ahead once) counts as long ago, or it would silence an alert until the clock gets there."""
    age = now() - then
    return age if age >= 0 else float("inf")


def prune_events(events):
    """Forget old cooldown records, and the oldest ones beyond EVENT_MAX."""
    for key in [k for k, e in events.items() if _age(e.get("last", 0)) > EVENT_KEEP]:
        del events[key]
    if len(events) > EVENT_MAX:
        for key in sorted(events, key=lambda k: events[k].get("last", 0))[: len(events) - EVENT_MAX]:
            del events[key]


_UNSAVED = {}  # path -> data that could not be written anywhere (this process only)
_THREADS = threading.Lock()


def _private(path, flags):
    return os.open(path, flags, 0o600)


class State:
    """Small JSON state file with an exclusive lock, shared by all monitors. A disk that is full or read-only must never stop a message, so update() does not
    raise for it: the data goes to SPARE_DIR, or stays in this process when that is missing too, until the file can be written again."""

    def __init__(self, path=None):
        self.path = path or STATE_FILE
        self.spare = os.path.join(SPARE_DIR, os.path.basename(self.path))
        self.error = None  # why the last update could not be written to its real place

    @contextlib.contextmanager
    def _locked(self):
        with _THREADS, contextlib.ExitStack() as stack:
            for path in (self.path, self.spare):
                try:
                    lock = stack.enter_context(open(path + ".lock", "w", opener=_private))
                    if fcntl:
                        fcntl.flock(lock, fcntl.LOCK_EX)
                    break
                except OSError:
                    continue
            yield

    def read(self):
        """The current data. The spare copy only exists while the real file cannot be written, so it is the newer one."""
        if self.path in _UNSAVED:
            return _UNSAVED[self.path]
        for path in (self.spare, self.path):
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                return data
        return {}

    @staticmethod
    def _write(path, data):
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8", opener=_private) as fh:
                json.dump(data, fh)
            os.replace(tmp, path)
        except OSError:
            with contextlib.suppress(OSError):
                os.remove(tmp)
            raise

    def update(self, fn):
        with contextlib.suppress(OSError):
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with self._locked():
            data = self.read()
            result = fn(data)
            self.error = None
            try:
                self._write(self.path, data)
                _UNSAVED.pop(self.path, None)
                with contextlib.suppress(OSError):
                    os.remove(self.spare)
            except OSError as exc:
                self.error = exc.strerror or type(exc).__name__
                try:
                    self._write(self.spare, data)
                    _UNSAVED.pop(self.path, None)
                except OSError:
                    _UNSAVED[self.path] = data
            return result


QUEUE_MAX = 50          # undelivered messages kept; the oldest is dropped first
QUEUE_KEEP = 2 * 86400  # an undelivered message older than this is dropped
QUEUE_HOLD = 300        # longest time one delivery can take; meanwhile flush() leaves the message to the process that is sending it


def _queue(state=None):
    """The one-off messages that could not be delivered, next to the state file. It names channels, never webhook URLs."""
    return State(os.path.join(os.path.dirname((state or State()).path), "undelivered.json"))


def _fresh(data):
    return [m for m in data.get("messages", []) if now() - m["ts"] < QUEUE_KEEP]


def _keep(message, state=None):
    """Put a message into the queue; returns its id."""
    entry = dict(message, id=os.urandom(8).hex())

    def add(data):
        data["messages"] = (_fresh(data) + [entry])[-QUEUE_MAX:]
    _queue(state).update(add)
    return entry["id"]


def _settle(ident, wait, state=None):
    """The delivery of a queued message has ended: it leaves the queue, or with `wait` it is free for flush()."""
    def change(data):
        data["messages"] = [dict(m, hold=0) if m["id"] == ident else m for m in _fresh(data) if wait or m["id"] != ident]
    _queue(state).update(change)


def flush(state=None, hooks=None):
    """Send the messages that could not be delivered when they happened, oldest first, and say so in them. Stops at the first one that still cannot be sent;
    one that Discord refuses for good (a deleted webhook, for example) is dropped. Returns how many were delivered."""
    hooks = hooks if hooks is not None else load_webhooks()
    queue = _queue(state)
    if os.path.exists(queue.spare):
        queue.update(lambda data: None)  # back to the disk as soon as it can be written: the spare copy does not survive a reboot
    delivered = 0
    for m in _fresh(queue.read()):
        if 0 < m.get("hold", 0) - now() <= QUEUE_HOLD:
            continue  # being sent right now
        url = hooks.get(CHANNELS.get(m["channel"]))
        if not url:
            continue  # its webhook was taken away: it waits until it is too old
        happened = dt.datetime.fromtimestamp(m["ts"], dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        desc = f"Sent late: this happened at {happened} and could not be delivered then." + (f"\n{m['desc']}" if m["desc"] else "")
        ok, status = POST(url, {"embeds": [build_embed(m["severity"], f"{m['title']} (Late)", desc, m["fields"], m["ts"])]})
        if not ok:
            sys.stderr.write(f"vpsmon: late delivery to {m['channel']} failed (status {status})\n")
            if _may_work_later(status):
                break
        delivered += ok

        def remove(data, done=m["id"]):
            data["messages"] = [x for x in _fresh(data) if x["id"] != done]
        queue.update(remove)
    return delivered


def _may_work_later(status):
    """False when trying again is pointless (Discord refuses the message or the webhook) or a late message was already sent once without an answer."""
    return status != UNANSWERED and (status == 429 or not 400 <= status < 500)


def _send(channel, severity, title, description="", fields=None, ts=None, hooks=None, keep=False, key=None, state=None):
    """Returns (ok, settled). With `keep`, a message that cannot be delivered now stays queued for flush(). It is queued before it is sent, because a reboot or
    a restart can end this process while it is still trying. `settled` means that nobody has to send it again."""
    hooks = hooks if hooks is not None else load_webhooks()
    if not configured(channel, hooks):
        return False, False
    ts = ts if ts is not None else now()
    message = {"channel": channel, "severity": severity, "title": title, "desc": description, "fields": list(fields or []), "ts": ts, "key": key}
    ident = _keep(dict(message, hold=now() + QUEUE_HOLD), state) if keep else None
    ok, status = POST(hooks[CHANNELS[channel]], {"embeds": [build_embed(severity, title, description, fields, ts)]})
    wait = not ok and (status == UNANSWERED or _may_work_later(status))  # no answer: one more try, marked as late, because a second copy is better than a lost alert
    if ident:
        _settle(ident, wait, state)
    if not ok:
        sys.stderr.write(f"vpsmon: delivery to {channel} failed (status {status})\n")
    return ok, ok or bool(ident and wait)


def send(channel, severity, title, description="", fields=None, ts=None, hooks=None, keep=False):
    return _send(channel, severity, title, description, fields, ts, hooks, keep)[0]


def notify(channel, severity, title, description="", fields=None, key=None, cooldown=0, state=None, hooks=None):
    """Send an event. With `key` and `cooldown`, repeats inside the cooldown are suppressed and counted. An event happens once, so one that cannot be delivered
    now is queued and sent late."""
    hooks = hooks if hooks is not None else load_webhooks()
    if not configured(channel, hooks):
        return False  # nothing is recorded, so an event that happens before the webhook exists does not count as announced
    state = state or State()
    if key and cooldown:
        def check(data):
            events = data.setdefault("events", {})
            prune_events(events)
            entry = events.get(key)
            if entry and _age(entry["last"]) < cooldown:
                entry["suppressed"] = entry.get("suppressed", 0) + 1
                return None
            return entry.get("suppressed", 0) if entry else 0
        suppressed = state.update(check)
        if suppressed is None:
            return False
        if suppressed:
            fields = list(fields or []) + [("Repeats", f"{suppressed} suppressed", True)]
    ok, settled = _send(channel, severity, title, description, fields, hooks=hooks, keep=True, state=state)
    if key and cooldown and settled:
        state.update(lambda data: data.setdefault("events", {}).__setitem__(key, {"last": now(), "suppressed": 0}))
    return ok


def alert(key, channel, severity, title, description="", fields=None, renotify=0, state=None, hooks=None, keep=False):
    """Raise a stateful problem once; optionally remind every `renotify` seconds while it persists. `keep` is for a caller that reports a problem only once:
    a message that cannot be delivered is queued, because no next check raises it again."""
    hooks = hooks if hooks is not None else load_webhooks()
    if not configured(channel, hooks):
        return False  # nothing is recorded: once a webhook exists, a problem that is still there is announced
    state = state or State()

    def check(data):
        # Until the message is delivered the record says that it still has to be told, so nothing is lost when this process ends while it is sending.
        entry = data.setdefault("problems", {}).get(key)
        if entry is None or "closing" in entry:  # new, or back while its recovery message is being sent
            data["problems"][key] = {"since": now(), "last": now(), "sev": ""}
            return "new"
        if entry.get("sev") != severity:  # escalation or de-escalation: always tell
            entry["sev"] = ""
            return "change"
        if renotify and _age(entry["last"]) >= renotify:
            entry["last"] = 0
            return "remind"
        return None
    verdict = state.update(check)
    if not verdict:
        return False
    if verdict == "remind":
        title = f"{title} (Ongoing)"
    ok, settled = _send(channel, severity, title, description, fields, hooks=hooks, keep=keep, key=key, state=state)

    def record(data):
        entry = data.setdefault("problems", {}).get(key)
        if entry is None:
            return
        if settled:
            entry["sev"], entry["last"] = severity, now()
        elif verdict == "new":  # Discord could not be reached: the next check raises it again
            del data["problems"][key]
    state.update(record)
    return ok


def humanize(seconds):
    seconds = int(seconds)
    parts = []
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if seconds >= size or (unit == "s" and not parts):
            parts.append(f"{seconds // size}{unit}")
            seconds %= size
    return " ".join(parts[:2])


def resolve(key, channel, title, description="", fields=None, state=None, hooks=None, keep=False):
    """Send a recovery message (with the outage duration) if the problem was active. `keep` as in alert()."""
    hooks = hooks if hooks is not None else load_webhooks()
    if not configured(channel, hooks):
        return False
    state = state or State()
    ident = os.urandom(8).hex()

    def check(data):
        # The problem stays on record until its recovery message is delivered: when this process ends before that, the next check sends it.
        entry = data.setdefault("problems", {}).get(key)
        if entry is not None:
            entry["closing"] = ident
        return entry and dict(entry)

    def close(data, done=True):
        entry = data.setdefault("problems", {}).get(key)
        if entry is None or entry.get("closing") != ident:
            return  # the problem came back meanwhile
        if done:
            del data["problems"][key]
        else:
            del entry["closing"]
    entry = state.update(check)
    if entry is None:
        return False
    duration = now() - entry["since"]
    fields = list(fields or []) + [("Duration", humanize(duration), True)]
    if keep and any(m.get("key") == key for m in _fresh(_queue(state).read())):
        # The problem itself is still waiting to be sent: the recovery joins it, or it would arrive first and the problem would look open.
        _keep({"channel": channel, "severity": "ok", "title": title, "desc": description, "fields": fields, "ts": now(), "key": key}, state)
        state.update(close)
        return False
    ok, settled = _send(channel, "ok", title, description, fields, hooks=hooks, keep=keep, key=key, state=state)
    state.update(lambda data: close(data, settled))  # not delivered: the next check announces the recovery, with the full duration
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
