#!/usr/bin/env python3
"""Unpacks the documentation site artifact for the publishing stage, refusing anything that is not plain static content.

  python3 tools/unpack_site.py ARCHIVE DEST [--policy .privacy-policy.json]

The archive was built by an unprivileged job and travels between jobs, so it is treated as untrusted input: only regular files and directories are
accepted, every path must stay inside DEST, links and special files are refused, only the web file types the privacy policy lists for the generated
site (and the few plain-text names in ALLOWED_NAMES) are accepted, and there are limits on the number and the total size of the files. DEST must not
exist yet or must be empty.
"""
import argparse
import json
import os
import sys
import tarfile

MAX_FILES = 5000
MAX_BYTES = 200 * 1024 * 1024
# Plain-text files a generator ships without an extension, accepted by exact name: .nojekyll, and the licence notice of the theme's bundled scripts
# (assets/javascripts/LICENSE), which has to travel with them. The privacy scan of the published branch still reads their content.
ALLOWED_NAMES = (".nojekyll", "LICENSE")


def allowed_extensions(policy_path):
    with open(policy_path, encoding="utf-8") as fh:
        extensions = json.load(fh).get("generated_site_extensions", [])
    if not extensions:
        raise SystemExit("the policy lists no generated_site_extensions: refusing to unpack anything")
    return {e.lower() for e in extensions}


def clean_name(name):
    if not name or name.startswith(("/", "\\")) or "\\" in name or (len(name) > 1 and name[1] == ":"):
        raise ValueError(f"unsafe path {name!r}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"unsafe path {name!r}")
    return parts


def unpack(archive, dest, extensions):
    if os.path.exists(dest) and os.listdir(dest):
        raise SystemExit(f"{dest} is not empty")
    os.makedirs(dest, exist_ok=True)
    total = 0
    count = 0
    with tarfile.open(archive, "r:") as tar:
        members = tar.getmembers()
        if len(members) > MAX_FILES:
            raise SystemExit(f"too many entries in the archive (more than {MAX_FILES})")
        plan = []
        for member in members:
            if member.isdir():
                if member.name in (".", "./"):
                    continue
                plan.append((member, clean_name(member.name)))
                continue
            if not member.isfile():
                raise SystemExit(f"refused: {member.name!r} is not a regular file or directory (links and special files are not allowed)")
            parts = clean_name(member.name)
            if os.path.splitext(parts[-1])[1].lower() not in extensions and parts[-1] not in ALLOWED_NAMES:
                raise SystemExit(f"refused: {member.name!r} is not a web file type the policy allows")
            total += member.size
            count += 1
            if total > MAX_BYTES:
                raise SystemExit("refused: the archive is larger than the size limit")
            plan.append((member, parts))
        root = os.path.realpath(dest)
        for member, parts in plan:
            target = os.path.realpath(os.path.join(root, *parts))
            if target != root and not target.startswith(root + os.sep):
                raise SystemExit(f"refused: {member.name!r} would leave the destination")
            if member.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with tar.extractfile(member) as src, open(target, "wb") as out:
                out.write(src.read())
    return count


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("archive")
    ap.add_argument("dest")
    ap.add_argument("--policy", default=".privacy-policy.json")
    args = ap.parse_args(argv)
    count = unpack(args.archive, args.dest, allowed_extensions(args.policy))
    print(f"unpacked {count} file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
