#!/usr/bin/env sh
# Runs a Python script of this repository with whatever Python 3 the machine has (Windows Git Bash and Linux),
# in isolated mode (no user site, no current-directory imports). Usage: scripts/py.sh scripts/<file>.py args...
set -eu
for cand in python3 python py; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
    exec "$cand" -I "$@"
  fi
done
echo "Python 3.8 or newer is required (python3, python or py was not found or is too old)" >&2
exit 2
