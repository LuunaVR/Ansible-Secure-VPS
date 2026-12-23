#!/usr/bin/env python3
"""Repository policy checks that complement the privacy scan (see the development documentation).

  identity                   before a commit: the commit identity and timestamps that git is about to use
  commits BASE HEAD          every new commit between two points: identity, UTC timestamps, signature, and the scanner's line rules on names and message
  names                      reads the pre-push ref list on stdin: the scanner's line rules on branch and tag names; a tag's identity, time zone and
                             message are judged like a commit's; a release tag (v*) must be annotated
  refs                       reads the pre-push ref list on stdin: nothing under refs/agents (or other private refs) may leave
Each failure names the rule and how to fix it. Messages never include e-mail addresses, names or matched text, only what is wrong.
Exit codes: 0 ok, 1 policy violation, 2 the check could not run (never treated as a pass).
"""
import argparse
import os
import re
import subprocess
import sys

NOREPLY = "@users.noreply.github.com"
ZERO = "0" * 40
BLOCKED_REF_PREFIXES = ("refs/agents/", "refs/stash", "refs/original/", "refs/notes/", "refs/replace/", "refs/bundles/")
GOOD_SIGNATURES = {"G", "U"}  # good signature (U: good, key validity not set locally)
GITHUB_WEB_COMMITTER = "noreply@github.com"  # the committer of a commit GitHub itself creates when a pull request is merged in the web interface
UTC_HELP = "commit with the UTC wrapper: scripts/commit.sh -m 'type: subject'  (or: TZ=UTC git commit ...)"
TAG_HELP = "delete the local tag and create it again: TZ=UTC git tag -s <tag> -m '<message>'"
SIGNATURE_BLOCK = re.compile(r"^-----BEGIN (PGP|SSH) SIGNATURE-----$.*?^-----END \1 SIGNATURE-----$", re.S | re.M)


def git(args, check=True):
    # git writes UTF-8 whatever the code page of the machine is, and a name that was decoded wrongly would not match a private pattern
    proc = subprocess.run(["git"] + args, capture_output=True, encoding="utf-8", errors="replace")
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed")
    return proc.stdout.strip()


def line_rules():
    """The scanner's line rules with the tracked policy and, where they exist, the private values: a function from a text to the ids of the rules it breaks."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import privacy_scan as ps
    root = git(["rev-parse", "--show-toplevel"])
    ps.POLICY = ps.load_policy(root)
    broken = []
    private = ps.load_private_patterns(root, broken)
    if broken:
        raise RuntimeError("the private patterns cannot be used: run scripts/privacy-scan.sh for the reason")
    return lambda text: sorted({rule for line in text.split("\n") for rule in ps.scan_line(line, private)})


def text_problems(where, fields, scan):
    """Names the field and the rules it breaks, never its text."""
    found = [(field, scan(text)) for field, text in fields]
    return [f"{where}: {field} breaks a privacy rule ({', '.join(rules)}): use a generic text" for field, rules in found if rules]


def ident_problems(label, email, tz, utc_help=UTC_HELP):
    out = []
    if not email.lower().endswith(NOREPLY):
        out.append(f"{label} e-mail is not a GitHub noreply address: git config --local user.email '<id>+<handle>{NOREPLY}'")
    if tz != "+0000":
        out.append(f"{label} time zone is not UTC: {utc_help}")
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


def check_commits(base, head, signatures=True, allow_github_web=False, owner_login=None, scan=None):
    """Identity, UTC and signature of every new commit. `allow_github_web` and `owner_login` apply to commits GitHub created for a merged pull request.
    `scan` (see line_rules) also judges the names and the message, but not those of such a GitHub commit: they are a contributor's or Dependabot's."""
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
            own = (f"+{owner_login.lower()}{NOREPLY}", f"{owner_login.lower()}{NOREPLY}") if owner_login else None
            authored_by_owner = own is None or ae.lower().endswith(own[0]) or ae.lower() == own[1]
            for label, date in ((("author", ai),) if authored_by_owner else ()) + (("committer", ci),):
                if date.split(" ")[-1] != "+0000":
                    problems.append(f"commit {short}: GitHub merge commit {label} time zone is not UTC")
            continue
        for label, email, date in (("author", ae, ai), ("committer", ce, ci)):
            for p in ident_problems(label, email, date.split(" ")[-1]):
                problems.append(f"commit {short}: {p.split(':')[0]}")
        if signatures and sig not in GOOD_SIGNATURES:
            problems.append(f"commit {short}: not signed with a good signature (status {sig}): sign it (git commit -S) or fix the key setup")
    # a message has several lines, so it is read apart from the one-line fields above; a merge commit is included, because its text is published too
    records = git(["log", "-z", "--format=%H%x1f%ce%x1f%an%x1f%cn%x1f%B"] + rng).split("\0") if scan else []
    for record in filter(str.strip, records):
        sha, ce, author, committer, message = record.strip("\n").split("\x1f", 4)
        if not (allow_github_web and ce.lower() == GITHUB_WEB_COMMITTER):
            problems += text_problems(f"commit {sha[:9]}", [("the author name", author), ("the committer name", committer), ("the message", message)], scan)
    return problems


def check_tag(sha, scan):
    """The tag object itself: its tagger is published like the author of a commit, and its message like a commit message."""
    header, _, message = git(["cat-file", "tag", sha]).partition("\n\n")
    fields = dict(line.split(" ", 1) for line in header.split("\n") if " " in line)
    where = f"tag object {sha[:9]}"
    m = re.match(r"^(.*?) ?<([^>]*)> \d+ ([+-]\d{4})$", fields.get("tagger", ""))
    if not m:
        return [f"{where}: the tagger cannot be read: {TAG_HELP}"]
    problems = [f"{where}: {p}" for p in ident_problems("tagger", m.group(2), m.group(3), TAG_HELP)]
    message = SIGNATURE_BLOCK.sub("", message)
    problems += text_problems(where, [("the tagger name", m.group(1)), ("the tag name", fields.get("tag", "")), ("the message", message)], scan)
    if fields.get("type") == "tag":  # a tag of a tag publishes both
        problems += check_tag(fields["object"], scan)
    return problems


def check_names(stream, scan):
    """What a push publishes besides commits and files: the names of the branches and tags, and the tag objects. A ref is reported by its place in the push,
    because its name can be the very thing that must not be shown."""
    problems = []
    updates = [parts for parts in map(str.split, stream) if len(parts) == 4]
    for number, (_local_ref, local_sha, remote_ref, _remote_sha) in enumerate(updates, 1):
        if local_sha == ZERO:
            continue  # a deletion
        where = f"ref {number} of this push"
        kind = "tag" if remote_ref.startswith("refs/tags/") else "branch"
        problems += text_problems(where, [(f"the {kind} name", re.sub(r"^refs/(heads|tags)/", "", remote_ref))], scan)
        if git(["cat-file", "-t", local_sha]) == "tag":
            problems += check_tag(local_sha, scan)
        elif remote_ref.startswith("refs/tags/v"):
            problems.append(f"{where}: a release tag (v*) must be annotated, this one is lightweight: {TAG_HELP}")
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
                   help="CI report only: relaxed rules for commits GitHub created for a merged pull request")
    c.add_argument("--owner-login", default=None,
                   help="the repository owner's GitHub login")
    sub.add_parser("refs")
    sub.add_parser("names")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "identity":
            problems = check_identity()
        elif args.cmd == "commits":
            problems = check_commits(args.base, args.head, signatures=not args.no_signatures, allow_github_web=args.allow_github_web_commits,
                                     owner_login=args.owner_login, scan=line_rules())
        elif args.cmd == "names":
            problems = check_names(sys.stdin, line_rules())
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
