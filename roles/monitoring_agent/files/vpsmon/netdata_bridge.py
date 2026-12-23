"""The only command Netdata's alarm script may run as root (through sudo): it turns a Netdata alarm into a system-channel notification.

Netdata is a large, network-facing program, so it is given a narrow tool instead of the general vpsmon-notify. It cannot choose the channel (always
system), the problem key (always "netdata-" plus a numeric alarm id, so it cannot touch another monitor's problems) or the severity (warning or
critical), and every text it supplies is cleaned and limited in length.
"""
import re
import sys

from vpsmon import notify

ALARM_ID = re.compile(r"[0-9]{1,12}")
SEVERITIES = ("warning", "critical")
USAGE = "usage: vpsmon-netdata-notify alert ID warning|critical ALARM STATUS VALUE INFO | resolve ID ALARM"


def clean(text, limit):
    """Printable characters only (no control characters or line breaks), cut to `limit`."""
    return "".join(ch if ch.isprintable() else " " for ch in str(text))[:limit]


def main(argv=None, **kw):
    argv = sys.argv[1:] if argv is None else list(argv)
    if len(argv) < 2 or argv[0] not in ("alert", "resolve") or not ALARM_ID.fullmatch(argv[1]):
        sys.stderr.write(USAGE + "\n")
        return 2
    key = f"netdata-{argv[1]}"
    if argv[0] == "alert":
        if len(argv) != 7 or argv[2] not in SEVERITIES:
            sys.stderr.write(USAGE + "\n")
            return 2
        _, _, severity, alarm, status, value, info = argv
        notify.alert(key, "system", severity, f"Alarm: {clean(alarm, 120)}", clean(info, 400),
                     [("Status", clean(status, 40)), ("Value", clean(value, 80))], renotify=21600, keep=True, **kw)  # Netdata reports a change once, so a message that fails is queued
        return 0
    if len(argv) != 3:
        sys.stderr.write(USAGE + "\n")
        return 2
    notify.resolve(key, "system", f"Alarm Cleared: {clean(argv[2], 120)}", keep=True, **kw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
