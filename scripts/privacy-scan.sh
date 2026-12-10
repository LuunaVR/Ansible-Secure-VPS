#!/usr/bin/env sh
# The publication gate: project privacy rules plus Gitleaks (both redacted, fail closed).
# Usage: scripts/privacy-scan.sh [--staged | --pushed <commit> | --history <commit>...]
# Details and the rule list: the development documentation and scripts/privacy_scan.py. Needs scripts/install-tools.sh once.
set -eu
CALLER=$(pwd)
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
exec "$ROOT/scripts/py.sh" "$ROOT/scripts/privacy_scan.py" --repo "$CALLER" --tools "$ROOT" "$@"
