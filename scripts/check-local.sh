#!/usr/bin/env sh
# Checks the untracked local/ folder: required files, templates filled in, parseable, required variables defined, private permissions. Prints names only.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
exec "$ROOT/scripts/py.sh" "$ROOT/scripts/local_config.py" check "$@"
