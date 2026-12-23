"""Boot notifier: tells the uptime and system channels that the server started, whether the last shutdown was clean, and the downtime."""
import json
import subprocess
import sys
import time

from vpsmon import notify

CLEAN_MARKERS = ("Reached target reboot.target", "Reached target poweroff.target", "Reached target shutdown.target", "Shutting down.", "systemd-shutdown", "System Reboot", "System Power Off", "Stopped target")


def previous_boot_info():
    """Return (clean, last_timestamp_s) for the previous boot, or (None, None) when no previous journal exists. Only the lines of the system manager (PID 1)
    say how the server stopped: a user's own manager also stops its targets, at every logout."""
    out = subprocess.run(["journalctl", "-b", "-1", "-o", "json", "--no-pager", "-n", "400"], capture_output=True, text=True).stdout
    last, msgs = None, []
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        last = int(e.get("__REALTIME_TIMESTAMP", 0)) / 1e6
        if str(e.get("_PID", "")) == "1":
            msgs.append(str(e.get("MESSAGE", "")))
    if last is None:
        return None, None
    return any(any(m in msg for m in CLEAN_MARKERS) for msg in msgs), last


def main(argv=None):
    time.sleep(15)  # let the network settle
    clean, last = previous_boot_info()
    boot_ts = time.time() - float(open("/proc/uptime").read().split()[0])
    down = None if last is None else max(0, boot_ts - last)
    fields = [("Last Shutdown", {True: "Clean", False: "Not clean", None: "Unknown"}[clean])]
    if down is not None:
        fields.append(("Downtime", notify.humanize(down)))
    if clean is False:
        notify.send("system", "critical", "Unexpected Reboot", "No normal shutdown was logged.", fields, keep=True)
    else:
        notify.send("system", "info", "Server Started", "", fields, keep=True)
    notify.send("uptime", "ok", "Back Online", "", fields, keep=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
