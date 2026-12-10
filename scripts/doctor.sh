#!/usr/bin/env sh
# Checks that the repository's enforcement is actually active on this machine (hooks, scanner, configuration, ignore rules, identity,
# private-ref protection, local-folder permissions). Independent of the git hooks. Usage: scripts/doctor.sh [--quiet]
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
exec "$ROOT/scripts/py.sh" "$ROOT/scripts/doctor.py" "$@"
