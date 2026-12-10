#!/usr/bin/env python3
"""Rebuilds and checks the untracked local/ folder from safe templates, so a fresh clone (or another machine) can be made working by supplying only
the missing values. It never prints a value, only file names and variable names.

  local_config.py init     create local/ from templates/local/ (never overwrites an existing file), set private permissions, and place the
                           local agent-instruction file; then list what still has to be filled in
  local_config.py check    verify that every required file exists, is no longer the untouched template, parses, defines the required variables
                           and (on Linux and macOS) is private to this user; exit 1 when something is missing

The expected structure is described by templates/local/manifest.txt (one entry per line: `required PATH`, `optional PATH`, or `variable PATH NAME`)
and documented in docs/onboarding-and-recovery.md. Template files end in .example; the .example suffix is dropped in local/.
"""
import argparse
import json
import os
import shutil
import stat
import sys

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TEMPLATES = "templates/local"
AGENT_SOURCE = "agent-instructions.md"  # untracked master (in local/) of the repository-specific agent instructions


def manifest(root):
    entries = []
    path = os.path.join(root, TEMPLATES, "manifest.txt")
    if not os.path.exists(path):
        return entries
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                entries.append(line.split())
    return entries


def template_files(root):
    base = os.path.join(root, TEMPLATES)
    for dirpath, _dirs, files in os.walk(base):
        for name in files:
            if name == "manifest.txt":
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, base).replace(os.sep, "/")
            yield full, rel


def target_rel(rel):
    return rel[: -len(".example")] if rel.endswith(".example") else (rel.replace(".example.", ".", 1) if ".example." in rel else rel)


def private_mode(path, is_dir):
    if os.name == "nt":
        return
    os.chmod(path, 0o700 if is_dir else 0o600)


def init(root):
    created, kept = [], []
    local = os.path.join(root, "local")
    os.makedirs(local, exist_ok=True)
    private_mode(local, True)
    for src, rel in sorted(template_files(root)):
        dest = os.path.join(local, target_rel(rel).replace("/", os.sep))
        if os.path.exists(dest):
            kept.append(os.path.relpath(dest, root))
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copyfile(src, dest)
        created.append(os.path.relpath(dest, root))
    # Agent instruction files are never tracked (not even as a template). The repository-specific instructions are kept only in local/, and the
    # copy that coding agents read lives at the repository root, where git ignores it. Restoring it is a copy from the local master.
    source = os.path.join(local, AGENT_SOURCE)
    target = os.path.join(root, "CLAUDE.md")
    if os.path.exists(source) and not os.path.exists(target):
        shutil.copyfile(source, target)
        created.append("CLAUDE.md")
    for dirpath, dirs, files in os.walk(local):
        for d in dirs:
            private_mode(os.path.join(dirpath, d), True)
        for f in files:
            private_mode(os.path.join(dirpath, f), False)
    return created, kept


def load_structured(path):
    ext = os.path.splitext(path)[1].lower()
    with open(path, encoding="utf-8") as fh:
        if ext == ".json":
            return json.load(fh)
        if ext in (".yml", ".yaml"):
            return yaml.safe_load(fh)
    return None


def same_file(a, b):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        return fa.read() == fb.read()


def check(root):
    problems, notes = [], []
    local = os.path.join(root, "local")
    templates = {target_rel(rel): src for src, rel in template_files(root)}
    for entry in manifest(root):
        kind, rel = entry[0], entry[1]
        path = os.path.join(local, rel.replace("/", os.sep))
        tpl = templates.get(rel, "")
        if kind in ("required", "optional"):
            if not os.path.exists(path):
                (problems if kind == "required" else notes).append(f"{kind} file missing: local/{rel}")
                continue
            if tpl and kind == "required" and same_file(path, tpl):
                problems.append(f"still the untouched template: local/{rel}")
            try:
                load_structured(path)
            except (ValueError, yaml.YAMLError):
                problems.append(f"does not parse: local/{rel}")
        elif kind == "variable" and len(entry) >= 3:
            name = entry[2]
            try:
                data = load_structured(path) if os.path.exists(path) else None
            except (ValueError, yaml.YAMLError):
                data = None
            if not isinstance(data, dict) or name not in data:
                problems.append(f"variable not defined: {name} (local/{rel})")
    if os.name == "nt" and os.path.isdir(local):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import windows_acl  # native ACL inspection (read-only), because the Unix mode bits mean nothing on Windows
        acl_problems, acl_warnings, acl_error = windows_acl.broad_access(local)
        problems.extend(f"not private to this user: {p}" for p in acl_problems)
        notes.extend(f"inherited profile access: {w}" for w in acl_warnings[:3])
        if acl_error:
            problems.append("permissions could not be inspected: " + acl_error)  # fail closed: an inspection that cannot run is not a pass
    if os.name != "nt" and os.path.isdir(local):
        for dirpath, dirs, files in os.walk(local):
            for name in dirs + files:
                full = os.path.join(dirpath, name)
                if os.stat(full).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                    problems.append(f"not private to this user: {os.path.relpath(full, root)}")
                    break
    if not os.path.isfile(os.path.join(root, "CLAUDE.md")):
        notes.append("no local agent-instruction file (CLAUDE.md): restore local/agent-instructions.md from a backup, then run init; see the onboarding documentation")
    return problems, notes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["init", "check"])
    ap.add_argument("--root", default=ROOT)
    args = ap.parse_args(argv)
    if args.cmd == "init":
        created, kept = init(args.root)
        for c in created:
            print("created  " + c)
        for k in kept:
            print("kept     " + k)
        problems, _ = check(args.root)
        print("still to fill in:" if problems else "nothing left to fill in")
        for p in problems:
            print("  " + p)
        return 0
    problems, notes = check(args.root)
    for p in problems:
        print("MISSING  " + p)
    for n in notes:
        print("NOTE     " + n)
    print("local configuration check " + ("FAILED" if problems else "passed"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
