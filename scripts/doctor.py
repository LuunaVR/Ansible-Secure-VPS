#!/usr/bin/env python3
"""Checks that the repository's enforcement is actually active on this machine. It does not rely on the git hooks: it verifies the hooks,
the scanner, its configuration, the ignore rules, the commit identity, the protection of private refs and the local-folder permissions,
and exits non-zero on any failure (fail closed). Output names what is wrong and how to fix it, never a value.

  doctor.py            run every check
  doctor.py --quiet    only failures and warnings
Run it at the start of every working session and before every commit or push (scripts/preflight.sh does).
"""
import argparse
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import privacy_scan as ps  # noqa: E402
import repo_policy as rp  # noqa: E402

PASS, FAIL, WARN = "PASS", "FAIL", "WARN"

# Paths that must be ignored by git (representative of local configuration, credentials, secrets, diagnostics and generated sensitive files).
MUST_BE_IGNORED = [
    "local/anything", "local/environment/host.yml", "local/inventory/hosts.yml", "local/secrets/webhooks.env", "local/generated/services.md",
    ".local/tools/gitleaks/gitleaks", ".tools/scratch", ".env", ".env.production", "deploy/.env.local", "id_ed25519", "server.key", "server.pem",
    "secrets/token.txt", "diagnostics/trace.log", "output.log", "capture.pcap", "dump.sql.gz", "state.bak", "wg0.conf", "peer.psk",
    "CLAUDE.md", "CLAUDE.example.md", "AGENTS.md", "AGENTS.local.md", ".claude/settings.json", "notes.instructions.md",
    "scripts/__pycache__/x.cpython-310.pyc", "node_modules/pkg/index.js", ".venv/bin/python",
]
# Files that must NOT be ignored (tracked content would silently disappear from the repository).
MUST_NOT_BE_IGNORED = [
    ".github/workflows/ci.yml", ".githooks/pre-commit", ".gitleaks.toml", ".privacy-policy.json", "scripts/privacy_scan.py",
    "docs/index.md", "docs/assets/diagrams/overview-light.png", "templates/local/environment/vars.example.yml", "templates/local/secrets/webhooks.env.example", "roles/x/tasks/main.yml",
]


def git(*args, check=False):
    p = subprocess.run(["git"] + list(args), capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError("git " + args[0] + " failed")
    return p.stdout.strip(), p.returncode


def check_repository():
    out, rc = git("rev-parse", "--show-toplevel")
    return (PASS, "inside a git repository") if rc == 0 else (FAIL, "not inside a git repository")


def check_hooks_path():
    effective, _ = git("config", "--get", "core.hooksPath")
    if effective != ".githooks":
        return FAIL, "core.hooksPath is not '.githooks': run sh scripts/install-hooks.sh"
    return PASS, "core.hooksPath points at .githooks"


def check_hook_files():
    root, _ = git("rev-parse", "--show-toplevel")
    missing = []
    for name in ("pre-commit", "commit-msg", "pre-push"):
        path = os.path.join(root, ".githooks", name)
        try:
            with open(path, encoding="utf-8") as fh:
                if not fh.readline().startswith("#!"):
                    missing.append(name)
        except OSError:
            missing.append(name)
    for name in ("push_shape.py", "approve-push.sh"):  # the one-commit, one-push rule that the pre-push hook runs
        if not os.path.isfile(os.path.join(root, "scripts", name)):
            missing.append("scripts/" + name)
    if missing:
        return FAIL, "hook file missing or broken: " + ", ".join(missing)
    return PASS, "pre-commit, commit-msg and pre-push hooks present, with the push-shape check"


def check_gitleaks():
    root, _ = git("rev-parse", "--show-toplevel")
    exe = ps.gitleaks_path(root)
    if not exe:
        return FAIL, "gitleaks is not installed: run sh scripts/install-tools.sh"
    p = subprocess.run([exe, "version"], capture_output=True, text=True)
    version = p.stdout.strip()
    if p.returncode != 0 or version != ps.GITLEAKS_VERSION:
        return FAIL, f"gitleaks is not the pinned version {ps.GITLEAKS_VERSION}: run sh scripts/install-tools.sh"
    return PASS, f"gitleaks {version} installed"


def check_gitleaks_config():
    root, _ = git("rev-parse", "--show-toplevel")
    exe = ps.gitleaks_path(root)
    config = os.path.join(root, ".gitleaks.toml")
    if not exe or not os.path.isfile(config):
        return FAIL, ".gitleaks.toml or gitleaks is missing"
    with tempfile.TemporaryDirectory() as empty:
        p = subprocess.run([exe, "dir", ".", "--no-banner", "--redact", "--config", config, "--exit-code", "3"], cwd=empty, capture_output=True)
    if p.returncode != 0:
        return FAIL, ".gitleaks.toml is not valid for the pinned gitleaks (a scan of an empty folder did not pass)"
    return PASS, ".gitleaks.toml is valid"


def check_policy():
    root, _ = git("rev-parse", "--show-toplevel")
    try:
        ps.load_policy(root)
    except RuntimeError as exc:
        return FAIL, str(exc)
    return PASS, ".privacy-policy.json is valid"


def check_private_patterns():
    root, _ = git("rev-parse", "--show-toplevel")
    problems = []
    pats = ps.load_private_patterns(root, problems)
    if problems:
        return FAIL, "local/private-patterns.txt has an invalid pattern line"
    sources = {p.label.split(" ")[0] for p in pats if not p.label.startswith("operating system")}
    if not sources:
        return WARN, "no private values are present in local/: identity scanning applies only the generic rules (see docs/onboarding-and-recovery.md)"
    return PASS, f"identity scanning has private sources in {len(sources)} local file(s)"


def check_identity():
    try:
        problems = rp.check_identity()
    except (RuntimeError, OSError) as exc:
        return FAIL, f"could not read the commit identity: {exc}"
    hard = [p for p in problems if "time zone" not in p]
    soft = [p for p in problems if "time zone" in p]
    if hard:
        return FAIL, "; ".join(hard)
    if soft:
        return WARN, "this shell is not in UTC: commit with scripts/commit.sh (or git cu)"
    return PASS, "commit identity, UTC time stamps and signing are configured"


def check_ignore_rules():
    bad = []
    for path in MUST_BE_IGNORED:
        _, rc = git("check-ignore", "--no-index", "-q", path)
        if rc != 0:
            bad.append(path)
    wrongly = []
    for path in MUST_NOT_BE_IGNORED:
        _, rc = git("check-ignore", "--no-index", "-q", path)
        if rc == 0:
            wrongly.append(path)
    if bad:
        return FAIL, "not ignored (add to .gitignore): " + ", ".join(bad[:6]) + (" ..." if len(bad) > 6 else "")
    if wrongly:
        return FAIL, "wrongly ignored (tracked content would disappear): " + ", ".join(wrongly[:6])
    return PASS, f"{len(MUST_BE_IGNORED)} sensitive path patterns ignored, {len(MUST_NOT_BE_IGNORED)} tracked-content patterns not ignored"


def check_tracked_files():
    root, _ = git("rev-parse", "--show-toplevel")
    names = git("ls-files", "-z")[0].split("\0")
    bad = []
    for n in names:
        if not n:
            continue
        for rule in ps.path_findings(n, []):
            if rule in ("local-only-folder", "agent-or-instruction-file", "generated-artifact", "real-env-file", "unreviewable-artifact", "dizzy-file"):
                bad.append(n)
                break
    forced, _ = git("ls-files", "--cached", "-i", "--exclude-standard")
    if bad or forced:
        return FAIL, "tracked files that must never be tracked: " + ", ".join((bad + forced.split())[:6])
    return PASS, "no sensitive or ignored paths are tracked"


def check_local_permissions():
    root, _ = git("rev-parse", "--show-toplevel")
    local = os.path.join(root, "local")
    if not os.path.isdir(local):
        return WARN, "local/ does not exist: run sh scripts/init-local.sh to create it from the templates"
    if os.name == "nt":
        import windows_acl
        acl_problems, acl_warnings, acl_error = windows_acl.broad_access(local)
        if acl_error:
            return FAIL, "Windows permissions could not be inspected: " + acl_error
        if acl_problems:
            return FAIL, "local/ is accessible to others (" + acl_problems[0] + "): remove that access in the folder's Security settings (inheritance from a broad parent is the usual cause)"
        if acl_warnings:
            return WARN, "local/ has inherited profile access (" + acl_warnings[0] + "): not broad, but remove it if the folder holds secrets and the source is not needed"
        return PASS, "local/ is private to this user (native Windows ACLs checked: no broad or foreign access)"
    problems = []
    for dirpath, dirs, files in os.walk(local):
        for name in dirs + files:
            full = os.path.join(dirpath, name)
            mode = os.stat(full).st_mode & 0o777
            if mode & 0o077:
                problems.append(os.path.relpath(full, root))
    if os.stat(local).st_mode & 0o077:
        problems.append("local")
    if problems:
        return FAIL, "local/ is accessible to other users: chmod -R go-rwx local (e.g. " + problems[0] + ")"
    return PASS, "local/ is private to this user"


def check_private_refs():
    problems = []
    remotes = [r for r in git("remote")[0].split() if r]
    for r in remotes:
        if git("config", "--get", f"remote.{r}.mirror")[0].lower() == "true":
            problems.append(f"remote {r} is configured as a mirror")
        pushes = git("config", "--get-all", f"remote.{r}.push")[0]
        if "refs/agents" in pushes or "refs/*:refs/*" in pushes:
            problems.append(f"remote {r} has a push refspec that would publish private refs")
    if git("config", "--get", "push.default")[0] != "simple":
        problems.append("push.default is not 'simple': run sh scripts/install-hooks.sh")
    if problems:
        return FAIL, "; ".join(problems)
    count = len([l for l in git("for-each-ref", "refs/agents")[0].splitlines() if l])
    return PASS, f"no push configuration can publish private refs ({count} local checkpoint refs stay on this machine)"


def check_agent_instructions():
    root, _ = git("rev-parse", "--show-toplevel")
    found = [n for n in ("CLAUDE.md", "AGENTS.md") if os.path.isfile(os.path.join(root, n))]
    if not found:
        return WARN, "no local agent instruction file: restore CLAUDE.md from local/agent-instructions.md with scripts/init-local.sh (it stays untracked)"
    return PASS, "a local agent instruction file is present (and ignored by git)"


CHECKS = [
    ("repository", check_repository), ("hooks-path", check_hooks_path), ("hook-files", check_hook_files), ("gitleaks", check_gitleaks),
    ("gitleaks-config", check_gitleaks_config), ("policy", check_policy), ("private-patterns", check_private_patterns),
    ("identity", check_identity), ("ignore-rules", check_ignore_rules), ("tracked-files", check_tracked_files),
    ("local-permissions", check_local_permissions), ("private-refs", check_private_refs), ("agent-instructions", check_agent_instructions),
]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    failed = 0
    for name, fn in CHECKS:
        try:
            status, message = fn()
        except Exception as exc:  # an unexpected error is a failure, never a pass
            status, message = FAIL, f"check could not run ({type(exc).__name__})"
        if status == FAIL:
            failed += 1
        if status != PASS or not args.quiet:
            print(f"{status:4}  {name}: {message}")
    print(("doctor FAILED: %d check(s) failed" % failed) if failed else "doctor passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
