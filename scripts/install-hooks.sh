#!/usr/bin/env sh
# Turns on the repository's git hooks (.githooks): identity, UTC and signing checks plus the privacy scan before every
# commit, the one-line commit message rule, and the full publication gate before every push. Only changes this
# repository's own git configuration; undo with:
#   git config --local --unset core.hooksPath
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
git config --local core.hooksPath .githooks
# Push only the current branch by name, never tags or refs implicitly; an accidental --all or --mirror is still refused by the pre-push hook.
git config --local push.default simple
git config --local push.followTags false
# Convenience: "git cu -m 'type: subject'" commits with UTC timestamps (same as scripts/commit.sh).
git config --local alias.cu '!TZ=UTC git commit'
echo "git hooks enabled (core.hooksPath = .githooks)"
if [ -x "$ROOT/.local/tools/gitleaks/gitleaks" ] || [ -x "$ROOT/.local/tools/gitleaks/gitleaks.exe" ]; then
  echo "gitleaks: installed"
else
  echo "gitleaks: MISSING, run scripts/install-tools.sh (commits and pushes fail closed without it)"
fi
"$ROOT/scripts/py.sh" "$ROOT/scripts/repo_policy.py" identity || echo "fix the items above before committing (use scripts/commit.sh or 'git cu' for the UTC time stamps)"
