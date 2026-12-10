#!/usr/bin/env sh
# Records the owner's approval of ONE push, so that the pre-push hook lets exactly that push through. Run it only after the owner has explicitly approved
# this exact push (a commit approval is not a push approval). It never pushes anything. Each approval is good for one push of exactly that commit.
#   scripts/approve-push.sh main                       approve pushing the branch main as it is now
#   scripts/approve-push.sh v0.1.0                     approve pushing a tag
#   scripts/approve-push.sh --delete refs/heads/old    approve deleting a remote ref
#   scripts/approve-push.sh main --exception "reason"  approve a push that breaks the one-commit shape, with the owner's reason (loudly reported)
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
case "${1:-}" in
  --delete)
    shift
    exec "$ROOT/scripts/py.sh" "$ROOT/scripts/push_shape.py" approve --delete "$@" ;;
  "" | -*)
    echo "usage: $0 <branch-or-tag> [--exception REASON] | --delete <ref>" >&2
    exit 2 ;;
esac
exec "$ROOT/scripts/py.sh" "$ROOT/scripts/push_shape.py" approve "$@"
