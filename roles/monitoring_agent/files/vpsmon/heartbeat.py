"""Heartbeat client: pings an external dead-man's-switch URL (for example a Healthchecks.io check) once per run.

The URL is read from a root-only file and never appears on a command line. If the file does not exist yet, this does nothing; a URL that is not a plain https
link is refused without printing it.
"""
import os
import sys
import urllib.error
import urllib.request

from vpsmon.notify import plain_link

URL_FILE = os.environ.get("VPSMON_HEARTBEAT_URL_FILE", "/etc/vpsmon/heartbeat.url")


def read_url(path=None):
    try:
        with open(path or URL_FILE, encoding="utf-8") as fh:
            url = fh.read().strip()
    except FileNotFoundError:
        return None
    if url and not plain_link(url):
        sys.stderr.write(f"vpsmon-heartbeat: the content of {path or URL_FILE} is not one plain https link and is ignored\n")
        return None
    return url or None


def ping(url, timeout=10, opener=urllib.request.urlopen):
    """Return True on a 2xx answer. Network errors return False (the external service will raise the alarm)."""
    req = urllib.request.Request(url, headers={"User-Agent": "vpsmon-heartbeat/1.0"})
    try:
        with opener(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def main(argv=None):
    url = read_url()
    if not url:
        return 0
    ok = ping(url)
    if not ok:
        sys.stderr.write("vpsmon-heartbeat: ping failed\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
