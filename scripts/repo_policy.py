#!/usr/bin/env python3
"""Repository policy checks that complement the privacy scan (see the development documentation).

  identity                   before a commit: the commit identity and timestamps that git is about to use
  commits BASE HEAD          every new commit between two points: identity, UTC timestamps, signature
  refs                       reads the pre-push ref list on stdin: nothing under refs/agents (or other private refs) may leave
Each failure names the rule and how to fix it. Messages never include e-mail addresses or names, only what is wrong.
Exit codes: 0 ok, 1 policy violation, 2 the check could not run (never treated as a pass).
"""
import argparse
import re
import subprocess
import sys

NOREPLY = "@users.noreply.github.com"
ZERO = "0" * 40
BLOCKED_REF_PREFIXES = ("refs/agents/", "refs/stash", "refs/original/", "refs/notes/", "refs/replace/", "refs/bundles/")
GOOD_SIGNATURES = {"G", "U"}  # good signature (U: good, key validity not set locally)
GITHUB_WEB_COMMITTER = "noreply@github.com"  # the committer of a commit GitHub itself creates when a pull request is merged in the web interface
UTC_HELP = "commit with the UTC wrapper: scripts/commit.sh -m 'type: subject'  (or: TZ=UTC git commit ...)"


def git(args, check=True):
    proc = subprocess.run(["git"] + args, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed")
    return proc.stdout.strip()


def ident_problems(label, email, tz):
    out = []
    if not email.lower().endswith(NOREPLY):
        out.append(f"{label} e-mail is not a GitHub noreply address: git config --local user.email '<id>+<handle>{NOREPLY}'")
    if tz != "+0000":
        out.append(f"{label} time zone is not UTC: {UTC_HELP}")
    return out


def check_identity():
    problems = []
    for label, var in (("author", "GIT_AUTHOR_IDENT"), ("committer", "GIT_COMMITTER_IDENT")):
        ident = git(["var", var], check=False)
        m = re.match(r"^(.*) <([^>]*)> (\d+) ([+-]\d{4})$", ident)
        if not m:
            problems.append(f"{label} identity is not set: git config --local user.name and user.email")
            continue
        problems += ident_problems(label, m.group(2), m.group(4))
    if git(["config", "--get", "commit.gpgsign"], check=False).lower() != "true":
        problems.append("commits must be signed: git config --local commit.gpgsign true (and user.signingkey)")
    if not git(["config", "--get", "user.signingkey"], check=False):
        problems.append("no signing key configured: git config --local user.signingkey <key id>")
    return problems


def check_commits(base, head, signatures=True, allow_github_web=False):
    """Identity, UTC and signature of every new commit. With `allow_github_web` (used by the CI report only, never by the local hooks), the identity and
    signature of a commit that GitHub created when a pull request was merged are not judged: its author is the contributor, who follows no personal rule.
    Its time zone still is: GitHub stamps such a commit with the merging person's last known time zone unless the merge request names one, and a local
    time zone on main identifies the maintainer. Merge with the API and a `Time-Zone: Etc/UTC` header (see docs/development/releases.md)."""
    problems = []
    if base and base != ZERO and subprocess.run(["git", "cat-file", "-e", base + "^{commit}"], capture_output=True).returncode == 0:
        rng = [f"{base}..{head}"]
    else:  # a new branch (or a base that no longer exists): every commit that no remote-tracking branch has yet
        rng = [head, "--not", "--remotes"]
    fmt = "%H%x09%ae%x09%ce%x09%ai%x09%ci%x09%G?"
    for line in git(["log", "--no-merges", "--format=" + fmt] + rng).splitlines():
        sha, ae, ce, ai, ci, sig = line.split("\t")
        short = sha[:9]
        if allow_github_web and ce.lower() == GITHUB_WEB_COMMITTER:
            for label, date in (("author", ai), ("committer", ci)):
                if date.split(" ")[-1] != "+0000":
                    problems.append(f"commit {short}: GitHub merge commit {label} time zone is not UTC (merge through the API with a Time-Zone: Etc/UTC header)")
            continue
        for label, email, date in (("author", ae, ai), ("committer", ce, ci)):
            for p in ident_problems(label, email, date.split(" ")[-1]):
                problems.append(f"commit {short}: {p.split(':')[0]}")
        if signatures and sig not in GOOD_SIGNATURES:
            problems.append(f"commit {short}: not signed with a good signature (status {sig}): sign it (git commit -S) or fix the key setup")
    return problems


def check_refs(stream):
    problems = []
    for line in stream:
        parts = line.split()
        if len(parts) != 4:
            continue
        local_ref, local_sha, remote_ref, _remote_sha = parts
        if local_sha == ZERO:
            continue  # a deletion
        blocked = [ref for ref in (local_ref, remote_ref) if ref.startswith(BLOCKED_REF_PREFIXES)]
        if blocked:
            problems.append(f"refusing to push {blocked[0]}: editor checkpoint and private refs never leave this machine "
                            f"(push explicit branches or tags only: git push origin main; never --mirror or --all)")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("identity")
    c = sub.add_parser("commits")
    c.add_argument("base")
    c.add_argument("head")
    c.add_argument("--no-signatures", action="store_true", help="CI cannot verify signatures (it has no public keys)")
    c.add_argument("--allow-github-web-commits", action="store_true",
                   help="CI report only: do not judge commits that GitHub created when a pull request was merged in the web interface (the author is the contributor)")
    sub.add_parser("refs")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "identity":
            problems = check_identity()
        elif args.cmd == "commits":
            problems = check_commits(args.base, args.head, signatures=not args.no_signatures, allow_github_web=args.allow_github_web_commits)
        else:
            problems = check_refs(sys.stdin)
    except (RuntimeError, OSError, ValueError) as exc:
        print(f"policy check FAILED (fail closed): {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print("policy: " + p, file=sys.stderr)
    if problems:
        print(f"policy check FAILED: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print("policy check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
