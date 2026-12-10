#!/usr/bin/env sh
# Removes what the development tooling created inside this repository: everything under .local/ (pinned scanners,
# scratch). Never touches source files, local/ (your private notes and values), global configuration or other projects.
# Usage: scripts/cleanup.sh            dry run: lists what would be removed
#        scripts/cleanup.sh --apply    asks you to type the project name first
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
NAME=$(basename "$ROOT")
[ -f .gitleaks.toml ] && [ -d .githooks ] || { echo "refusing to run outside the project root" >&2; exit 1; }
if [ ! -d .local ]; then echo "nothing to remove: .local does not exist"; exit 0; fi
echo "would remove (inside the repository only):"
du -sh .local/* 2>/dev/null | sed 's/^/  /' || true
echo "  .local/ itself"
echo "kept: local/ (private values), source files, global git and tool configuration"
[ "${1:-}" = "--apply" ] || { echo "dry run only; run with --apply to remove"; exit 0; }
printf "type the project name (%s) to continue: " "$NAME"
read -r answer
[ "$answer" = "$NAME" ] || { echo "not confirmed, nothing removed"; exit 1; }
rm -rf .local
echo "removed .local/. Reinstall the scanners with scripts/install-tools.sh"
