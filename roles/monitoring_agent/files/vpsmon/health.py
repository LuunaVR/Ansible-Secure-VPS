"""Health of the monitoring itself: reports on the system channel when a monitoring service that should be running is not.

It is independent of the security watcher and of the heartbeat. A stopped watcher does not mean the host is offline (that is the heartbeat's job, from
outside), and a failed monitor must not depend on the thing that failed to be noticed. It runs from its own timer, reads which units to expect from the
same root-only configuration file as the other monitors, and stays silent when no system webhook is configured yet. The same run reports a state directory
that cannot be written, and sends the messages that could not be delivered when they happened.
"""
import json
import os
import re
import subprocess
import sys
import time

from vpsmon import notify

CONFIG_PATH = os.environ.get("VPSMON_SECURITY_CONFIG", "/etc/vpsmon/security.json")
UNIT = re.compile(r"[A-Za-z0-9:_.@-]+\.(service|timer)")
RESTART_GRACE = 30  # seconds: an upgrade or a playbook run may be restarting the service right now, and Netdata alone takes 15 to stop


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
    down = [unit for unit in units if not unit_active(unit, run)]
    if down:
        time.sleep(RESTART_GRACE)
        down = [unit for unit in down if not unit_active(unit, run)]
    for unit in units:
        key = f"mon-{unit}"
        if unit not in down:
            notify.resolve(key, "system", f"{unit} is running again", **kw)
        else:
            notify.alert(key, "system", "critical", f"Monitoring service down: {unit}",
                         "A monitoring service is not running, so what it watches is not being reported.", [("Service", unit)], renotify=21600, **kw)


def check_state(state=None, **kw):
    """One alert that names the problem when the state cannot be written. Messages still go out then, but cooldowns and open problems may be forgotten."""
    state = state or notify.State()
    state.update(lambda data: None)
    if state.error:
        notify.alert("state-file", "system", "critical", "Monitoring cannot save its state",
                     f"{os.path.dirname(state.path)} cannot be written: {state.error}. Alerts are still sent, but some may be repeated.", renotify=21600, state=state, **kw)
    else:
        notify.resolve("state-file", "system", "Monitoring can save its state again", state=state, **kw)


def main(argv=None):
    if notify.configured("system", quiet=True):  # without a sink there is nothing to report to, and nothing to record
        check_state()
        check(load_units())
    notify.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
