#!/usr/bin/env python3
"""The one-commit, one-push rule, enforced before anything leaves this machine (and repeated in CI for pushes that bypassed the hook).

Each approved body of work is exactly one cohesive commit per repository and one corresponding push, and a commit approval is never a push approval.

  check REMOTE        reads the pre-push ref list on stdin and checks every ref update:
                        - an approval record exists for exactly this ref and commit (created by approve; it is the separate push approval)
                        - a branch update brings exactly one new commit (a new branch brings one, or none when it points at a commit the remote already has)
                        - the update is a fast-forward and the new commit is not a merge
                        - only one branch is updated per push; tags may accompany it
                        - only branches and tags are pushed
                      An approval record can carry an explicit exception with a reason (a history import, a forced update the owner approved): the push is then
                      allowed with a loud notice. Without a record, or with a violation and no exception, the push is refused.
  consume             removes the approval records of the push that just passed every check (each approval is good for one push)
  approve REF         records the owner's approval of pushing REF as it is now (--delete for a deletion, --exception REASON for a reasoned exception)
  range BASE HEAD     CI: the commits of a push to a protected branch must be exactly one, linear (no hook, so no approval records)
Exit codes: 0 ok, 1 violation, 2 the check could not run (never treated as a pass). Output names refs and commits, never other values.
"""
import argparse
import hashlib
import os
import subprocess
import sys
import time

ZERO = "0" * 40
APPROVALS = "push-approvals"


class PolicyError(Exception):
    pass


def git(args, check=True):
    proc = subprocess.run(["git"] + args, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise PolicyError(f"git {args[0]} failed: {proc.stderr.strip()[:160]}")
    return proc


def approvals_dir():
    path = git(["rev-parse", "--absolute-git-dir"]).stdout.strip()
    return os.path.join(path, APPROVALS)


def record_path(remote_ref, sha):
    digest = hashlib.sha256(f"{remote_ref} {sha}".encode()).hexdigest()[:24]
    return os.path.join(approvals_dir(), digest)


def read_record(remote_ref, sha):
    path = record_path(remote_ref, sha)
    if not os.path.exists(path):
        return None
    record = {"path": path, "exception": ""}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            key, _, value = line.rstrip("\n").partition("=")
            record[key] = value
    return record


def write_record(remote_ref, sha, exception=""):
    os.makedirs(approvals_dir(), exist_ok=True)
    with open(record_path(remote_ref, sha), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"ref={remote_ref}\nsha={sha}\nexception={exception}\ncreated={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")


def commit_of(sha):
    return git(["rev-parse", "--verify", "--quiet", sha + "^{commit}"]).stdout.strip()


def exists(sha):
    return git(["cat-file", "-e", sha + "^{commit}"], check=False).returncode == 0


def new_commits(commit, remote_sha, remote_name):
    """Commits that the remote does not have yet. For an existing remote branch: everything the old tip cannot reach. For a new ref: everything no
    remote-tracking ref of that remote reaches (a stale tracking ref only makes this count higher, never lower, so it fails safe)."""
    if remote_sha != ZERO:
        if not exists(remote_sha):
            raise PolicyError("the remote has a commit this clone does not have: fetch and integrate it first")
        rng = [commit, "--not", remote_sha]
    else:
        rng = [commit, "--not", "--remotes=" + remote_name] if remote_name else [commit, "--not", "--remotes"]
    out = git(["rev-list", "--parents"] + rng).stdout.split("\n")
    return [line.split() for line in out if line.strip()]  # [sha, parent, parent...]


def parse(stream):
    for line in stream:
        parts = line.split()
        if len(parts) == 4:
            yield parts


def short(ref):
    return ref.replace("refs/heads/", "").replace("refs/tags/", "tag ")


def evaluate(updates, remote_name):
    """Return (problems, exceptions_used, consumed_records)."""
    problems, notices, records = [], [], []
    branches_with_content = []
    per_ref_violations = {}
    for local_ref, local_sha, remote_ref, remote_sha in updates:
        deletion = local_sha == ZERO
        label = short(remote_ref)
        record = read_record(remote_ref, local_sha)
        violations = []
        if not (remote_ref.startswith("refs/heads/") or remote_ref.startswith("refs/tags/")):
            violations.append("only branches and tags are pushed")
        if deletion:
            if record is None:
                problems.append(f"{label}: deleting a remote ref needs the owner's approval: scripts/approve-push.sh --delete {remote_ref}")
            else:
                records.append(record)
            continue
        commit = commit_of(local_sha)
        new = new_commits(commit, remote_sha, remote_name)
        if remote_ref.startswith("refs/heads/"):
            if remote_sha != ZERO and exists(remote_sha) and git(["merge-base", "--is-ancestor", remote_sha, commit], check=False).returncode != 0:
                violations.append("not a fast-forward (a forced or rewritten update)")
            if any(len(c) > 2 for c in new):
                violations.append("brings a merge commit (history must be linear)")
            limit_ok = len(new) == 1 if remote_sha != ZERO else len(new) in (0, 1)
            if not limit_ok:
                violations.append(f"brings {len(new)} new commits, but an approved body of work is exactly one cohesive commit per push")
            if new:
                branches_with_content.append(remote_ref)
        else:  # a tag: it may point at a commit the remote already has, or carry the one new commit
            if len(new) > 1 or any(len(c) > 2 for c in new):
                violations.append(f"brings {len(new)} new commits (a tag push carries at most the one approved commit)")
        per_ref_violations[remote_ref] = (violations, record, local_sha)
    if len(branches_with_content) > 1:
        for ref in branches_with_content:
            per_ref_violations[ref][0].append("more than one branch is pushed at once (one push per body of work)")
    for remote_ref, (violations, record, sha) in per_ref_violations.items():
        label = short(remote_ref)
        if record is None:
            problems.append(f"{label}: no approval record for {sha[:9]}: after the owner approves this exact push, run: scripts/approve-push.sh {remote_ref.replace('refs/heads/', '').replace('refs/tags/', '')}")
            continue
        records.append(record)
        if violations:
            if record.get("exception"):
                notices.append(f"EXCEPTION for {label}: {'; '.join(violations)} (approved with the reason: {record['exception']})")
            else:
                problems.extend(f"{label}: {v}" for v in violations)
    return problems, notices, records


def cmd_check(remote_name):
    problems, notices, _records = evaluate(list(parse(sys.stdin)), remote_name)
    for n in notices:
        print("push-shape: " + n, file=sys.stderr)
    for p in problems:
        print("push-shape: " + p, file=sys.stderr)
    if problems:
        print(f"push-shape check FAILED: {len(problems)} problem(s). Each approved body of work is one commit and one push; a commit approval is not a push approval.", file=sys.stderr)
        return 1
    print("push-shape check passed")
    return 0


def cmd_consume():
    _problems, _notices, records = evaluate(list(parse(sys.stdin)), "")
    for record in records:
        try:
            os.remove(record["path"])
        except OSError:
            pass
    return 0


def cmd_approve(ref, delete, exception):
    full = ref if ref.startswith("refs/") else None
    if full is None:
        if git(["show-ref", "--verify", "--quiet", "refs/tags/" + ref], check=False).returncode == 0 and git(["show-ref", "--verify", "--quiet", "refs/heads/" + ref], check=False).returncode != 0:
            full = "refs/tags/" + ref
        else:
            full = "refs/heads/" + ref
    if delete:
        write_record(full, ZERO, exception)
        print(f"approval recorded: deleting {full} on the remote")
        return 0
    sha = git(["rev-parse", "--verify", full]).stdout.strip()
    write_record(full, sha, exception)
    print(f"approval recorded: pushing {full} at {sha[:9]}" + (f" with the exception: {exception}" if exception else ""))
    print("It is good for one push of exactly this commit. Run it only after the owner has approved this exact push.")
    return 0


def cmd_range(base, head):
    if base and base != ZERO and exists(base):
        rng = [f"{base}..{head}"]
    else:
        rng = [head]
    commits = [line.split() for line in git(["rev-list", "--parents"] + rng).stdout.split("\n") if line.strip()]
    problems = []
    if len(commits) != 1:
        problems.append(f"the push brings {len(commits)} commits: an approved body of work is exactly one cohesive commit per push")
    if any(len(c) > 2 for c in commits):
        problems.append("the push brings a merge commit: history must be linear (squash instead)")
    for p in problems:
        print("push-shape: " + p, file=sys.stderr)
    if problems:
        return 1
    print("push-shape check passed")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("remote", nargs="?", default="")
    sub.add_parser("consume")
    a = sub.add_parser("approve")
    a.add_argument("ref")
    a.add_argument("--delete", action="store_true")
    a.add_argument("--exception", default="")
    r = sub.add_parser("range")
    r.add_argument("base")
    r.add_argument("head")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "check":
            return cmd_check(args.remote)
        if args.cmd == "consume":
            return cmd_consume()
        if args.cmd == "approve":
            return cmd_approve(args.ref, args.delete, args.exception.strip())
        return cmd_range(args.base, args.head)
    except (PolicyError, OSError, ValueError) as exc:
        print(f"push-shape check FAILED (fail closed): {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
