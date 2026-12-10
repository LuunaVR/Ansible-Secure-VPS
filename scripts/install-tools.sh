#!/usr/bin/env sh
# Installs pinned development tools into <repo>/.local/tools only (Gitleaks, actionlint, shellcheck). Each download is
# verified against a SHA-256 pinned in this script, not against a checksum file from the same release. No global
# installation, no PATH changes. Works in Git Bash on Windows and on Linux.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TOOLS="$ROOT/.local/tools"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) OS=windows ;;
  Linux) OS=linux ;;
  *) echo "unsupported platform: install gitleaks, actionlint and shellcheck by hand into .local/tools/gitleaks" >&2; exit 1 ;;
esac

sha_of() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | cut -d' ' -f1; }

# extract <archive> <member-basename> <destination>   (Python's zipfile/tarfile: no unzip needed)
extract() {
  "$ROOT/scripts/py.sh" - "$1" "$2" "$3" <<'PY'
import os, sys, tarfile, zipfile
archive, member, dest = sys.argv[1:4]
os.makedirs(dest, exist_ok=True)
if archive.endswith(".zip"):
    with zipfile.ZipFile(archive) as z:
        name = next(n for n in z.namelist() if n.rsplit("/", 1)[-1] == member)
        data = z.read(name)
else:
    with tarfile.open(archive) as t:
        m = next(x for x in t.getmembers() if x.isfile() and x.name.rsplit("/", 1)[-1] == member)
        data = t.extractfile(m).read()
out = os.path.join(dest, member)
with open(out, "wb") as fh:
    fh.write(data)
os.chmod(out, 0o755)
PY
}

# install <name> <version> <url> <asset> <sha256> <member>
install_tool() {
  name=$1; version=$2; url=$3; asset=$4; sha=$5; member=$6
  dest="$TOOLS/$name"
  mkdir -p "$dest/download"
  archive="$dest/download/$asset"
  curl -fsSL -o "$archive" "$url"
  got=$(sha_of "$archive")
  if [ "$got" != "$sha" ]; then
    echo "checksum mismatch for $asset: refusing to install (expected the pinned value, got something else)" >&2
    rm -rf "$dest/download"
    exit 1
  fi
  extract "$archive" "$member" "$dest"
  rm -rf "$dest/download"
  echo "$name $version installed under .local/tools/$name"
}

GITLEAKS_VERSION=8.30.1
if [ "$OS" = windows ]; then
  install_tool gitleaks "$GITLEAKS_VERSION" "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_windows_x64.zip" "gitleaks_${GITLEAKS_VERSION}_windows_x64.zip" d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e gitleaks.exe
else
  install_tool gitleaks "$GITLEAKS_VERSION" "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks
fi

AL_VERSION=1.7.12
if [ "$OS" = windows ]; then
  install_tool actionlint "$AL_VERSION" "https://github.com/rhysd/actionlint/releases/download/v$AL_VERSION/actionlint_${AL_VERSION}_windows_amd64.zip" "actionlint_${AL_VERSION}_windows_amd64.zip" 6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9 actionlint.exe
else
  install_tool actionlint "$AL_VERSION" "https://github.com/rhysd/actionlint/releases/download/v$AL_VERSION/actionlint_${AL_VERSION}_linux_amd64.tar.gz" "actionlint_${AL_VERSION}_linux_amd64.tar.gz" 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 actionlint
fi

SC_VERSION=0.11.0
if [ "$OS" = windows ]; then
  install_tool shellcheck "$SC_VERSION" "https://github.com/koalaman/shellcheck/releases/download/v$SC_VERSION/shellcheck-v$SC_VERSION.zip" "shellcheck-v$SC_VERSION.zip" 8a4e35ab0b331c85d73567b12f2a444df187f483e5079ceffa6bda1faa2e740e shellcheck.exe
else
  install_tool shellcheck "$SC_VERSION" "https://github.com/koalaman/shellcheck/releases/download/v$SC_VERSION/shellcheck-v$SC_VERSION.linux.x86_64.tar.gz" "shellcheck-v$SC_VERSION.linux.x86_64.tar.gz" b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6 shellcheck
fi
