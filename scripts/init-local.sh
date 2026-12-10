#!/usr/bin/env sh
# Creates the untracked local/ folder from the safe templates (never overwrites) and lists what still has to be filled in. See the development and onboarding documentation.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
exec "$ROOT/scripts/py.sh" "$ROOT/scripts/local_config.py" init "$@"
