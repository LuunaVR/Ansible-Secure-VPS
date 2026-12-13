"""Health of the monitoring itself: reports on the system channel when a monitoring service that should be running is not.

It is independent of the security watcher and of the heartbeat. A stopped watcher does not mean the host is offline (that is the heartbeat's job, from
outside), and a failed monitor must not depend on the thing that failed to be noticed. It runs from its own timer, reads which units to expect from the
same root-only configuration file as the other monitors, and stays silent when no system webhook is configured yet.
"""
import json
import os
import re
import subprocess
import sys

from vpsmon import notify

CONFIG_PATH = os.environ.get("VPSMON_SECURITY_CONFIG", "/etc/vpsmon/security.json")
UNIT = re.compile(r"[A-Za-z0-9:_.@-]+\.(service|timer)")


def load_units(path=None):
    """Units that should be running, from the configuration; names that are not plain unit names are ignored."""
    try:
        with open(path or CONFIG_PATH, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (FileNotFoundError, ValueError):
        return []
    return [u for u in cfg.get("monitoring_units", []) if isinstance(u, str) and UNIT.fullmatch(u)]


def unit_active(name, run=subprocess.run):
    return run(["systemctl", "is-active", "--quiet", name]).returncode == 0


def check(units, run=subprocess.run, **kw):
    """Alert once (and again every six hours) for each unit that is down; send a recovery message when it is back."""
    for unit in units:
        key = f"mon-{unit}"
        if unit_active(unit, run):
            notify.resolve(key, "system", f"{unit} is running again", **kw)
        else:
            notify.alert(key, "system", "critical", f"Monitoring service down: {unit}",
                         "A monitoring service is not running, so what it watches is not being reported.", [("Service", unit)], renotify=21600, **kw)


def main(argv=None):
    if not notify.configured("system", quiet=True):
        return 0  # no sink yet: nothing to report to, and nothing to record
    check(load_units())
    return 0


if __name__ == "__main__":
    sys.exit(main())
