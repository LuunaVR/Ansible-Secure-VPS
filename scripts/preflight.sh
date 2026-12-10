#!/usr/bin/env sh
# The same gate as the pre-commit and pre-push hooks, run on demand and independent of them. Use it before every commit and every push
# (it never commits or pushes anything, and a push still needs the owner's explicit approval). Fails closed.
#   scripts/preflight.sh            doctor, publication-set scan, staged scan (if anything is staged), and the outgoing commits
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
echo "== doctor"
"$ROOT/scripts/doctor.sh" --quiet
echo "== working tree (tracked files as on disk, including modified ones, plus untracked files)"
"$ROOT/scripts/privacy-scan.sh"
if [ -n "$(git diff --cached --name-only)" ]; then
  echo "== staged snapshot (the index)"
  "$ROOT/scripts/privacy-scan.sh" --staged
fi
if git rev-parse --verify -q HEAD >/dev/null; then
  head=$(git rev-parse HEAD)
  base=$(git rev-parse --verify -q "refs/remotes/origin/$(git symbolic-ref --short HEAD)" || echo "0000000000000000000000000000000000000000")
  echo "== outgoing commits (file versions and history not on the remote; 0 files means nothing is outstanding)"
  sh "$ROOT/scripts/check-commit-messages.sh" "$base" "$head"
  "$ROOT/scripts/py.sh" "$ROOT/scripts/repo_policy.py" commits "$base" "$head"
  "$ROOT/scripts/privacy-scan.sh" --pushed "$head"
  "$ROOT/scripts/privacy-scan.sh" --history "$head"
fi
echo "preflight passed: nothing has been committed or pushed. A push still needs the owner's explicit approval."
