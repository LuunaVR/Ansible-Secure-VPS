#!/usr/bin/env python3
"""Native Windows ACL inspection for the untracked local/ folder (read-only: it never changes a permission).

icacls saves the folder's security descriptors as SDDL, which names every principal by a locale independent SID or abbreviation. The check FAILS when an
allow entry grants access to anyone broader than the owner: Everyone, Users, Authenticated Users, Interactive, Network, Guests or Anonymous, or an account
other than the current user, SYSTEM and Administrators. Two inherited conditions that are normal for a user profile are reported as WARNINGS instead:
the sandboxed "application packages" principals, and an orphaned SID (an account that no longer exists on this computer, usually left over from a
migrated profile). Output names relative paths and the kind of principal, never an account name or SID.
Used by scripts/local_config.py and scripts/doctor.py; on other systems the Unix mode bits are checked instead."""
import os
import re
import shutil
import subprocess
import tempfile

BROAD = {"WD": "Everyone", "BU": "Users", "AU": "Authenticated Users", "IU": "Interactive", "NU": "Network", "BG": "Guests", "AN": "Anonymous",
         "S-1-1-0": "Everyone", "S-1-5-32-545": "Users", "S-1-5-11": "Authenticated Users", "S-1-5-4": "Interactive", "S-1-5-2": "Network",
         "S-1-5-32-546": "Guests", "S-1-5-7": "Anonymous"}
ALLOWED = {"SY", "BA", "CO", "OW", "S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-3-4"}  # SYSTEM, Administrators, creator owner, owner rights
APP_PACKAGES = {"AC", "RC", "S-1-15-2-1", "S-1-15-2-2"}  # ALL (RESTRICTED) APPLICATION PACKAGES: a default entry on user profile folders


def current_sid():
    try:
        out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"S-1-\d+(?:-\d+)+", out)  # local and domain accounts (S-1-5-21) and Microsoft or Entra accounts (S-1-12-1)
    return m.group(0) if m else None


def resolves(sid, _cache={}):
    """True when the SID belongs to an account this computer can name; False when it is orphaned; None when it could not be determined."""
    if sid in _cache:
        return _cache[sid]
    script = "try { [void]([System.Security.Principal.SecurityIdentifier]'%s').Translate([System.Security.Principal.NTAccount]); 'yes' } catch { 'no' }" % sid
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=60).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        out = ""
    _cache[sid] = True if out == "yes" else (False if out == "no" else None)
    return _cache[sid]


def parse_sddl_entries(text):
    """(relative path, [(ace type, trustee)]) for every object in an icacls /save file (pairs of lines: path, SDDL)."""
    lines = [line for line in text.splitlines() if line.strip()]
    result = []
    for i in range(0, len(lines) - 1, 2):
        path, sddl = lines[i].strip(), lines[i + 1].strip()
        aces = []
        for ace in re.findall(r"\(([^()]*)\)", sddl):
            parts = ace.split(";")
            if len(parts) >= 6:
                aces.append((parts[0], parts[5]))
        result.append((path, aces))
    return result


def classify(aces, me, resolver=resolves):
    """(problems, warnings): kinds of principal that an allow entry gives access to and that must not (problems) or should not (warnings) have it."""
    problems, warnings = set(), set()
    for kind, trustee in aces:
        if kind not in ("A", "OA"):
            continue
        if trustee in BROAD:
            problems.add(BROAD[trustee])
        elif trustee in ALLOWED or trustee == me:
            continue
        elif trustee in APP_PACKAGES:
            warnings.add("application packages (profile default)")
        elif resolver(trustee) is False:
            warnings.add("orphaned account (no longer exists here)")
        else:
            problems.add("another account")
    return sorted(problems), sorted(warnings)


def broad_access(folder, resolver=resolves):
    """Return (problems, warnings, error). problems and warnings: 'relative path: kinds'; error: why the inspection could not run (callers must fail)."""
    icacls = shutil.which("icacls")
    if not icacls:
        return [], [], "icacls was not found, so Windows permissions cannot be inspected"
    me = current_sid()
    if not me:
        return [], [], "the current account could not be determined, so Windows permissions cannot be judged"
    with tempfile.TemporaryDirectory() as tmp:
        saved = os.path.join(tmp, "acl.txt")
        subprocess.run([icacls, folder, "/save", saved, "/T", "/C"], capture_output=True, timeout=120)
        if not os.path.exists(saved):
            return [], [], "icacls could not read the permissions"
        with open(saved, "rb") as fh:
            raw = fh.read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16", "replace")
    elif b"\x00" in raw[:8]:  # icacls writes UTF-16 little endian without a byte order mark
        text = raw.decode("utf-16-le", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    entries = parse_sddl_entries(text)
    if not entries or not any(aces for _path, aces in entries):
        return [], [], "the saved permissions could not be parsed, so nothing was verified"  # never a vacuous pass
    problems, warnings = [], []
    for rel, aces in entries:
        bad, soft = classify(aces, me, resolver)
        if bad:
            problems.append(f"{rel or '.'}: {', '.join(bad)}")
        if soft:
            warnings.append(f"{rel or '.'}: {', '.join(soft)}")
    return problems, warnings, None
