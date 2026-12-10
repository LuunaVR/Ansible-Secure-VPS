#!/usr/bin/env sh
# Makes a commit with UTC author and committer timestamps (required by the repository policy; this machine's local time zone would
# otherwise be written into the commit). Runs the enforcement doctor first so a commit is never made with enforcement switched off.
# Everything after the name is passed to git commit. Usage: scripts/commit.sh -m 'docs: add backup runbook'
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
"$ROOT/scripts/doctor.sh" --quiet
TZ=UTC
export TZ
exec git commit "$@"
