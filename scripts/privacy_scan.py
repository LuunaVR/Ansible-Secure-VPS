#!/usr/bin/env python3
"""Publication gate: privacy and secret rules over what would be published, then Gitleaks. Fails closed.

Modes (all print only file, line and rule id, never the matched text):
  (default)        the publication set: tracked files plus untracked files that are not ignored
  --staged         exactly the git index (what a commit would contain)
  --pushed SHA     every file version reachable from SHA that no remote-tracking branch has yet (project rules only),
                   including a file that a later commit removes
  --history SHA..  Gitleaks over the history reachable from the given commits (their pushed history)
Exit codes: 0 passed, 1 findings, 2 the scan could not run (missing tool, unreadable file): never treated as a pass.

Private values (real addresses, hostnames, domains, assigned ports, account names, webhook URLs) are never written in this repository,
not even in a private one. They are read at run time from the permanently git-ignored local/ folder: every value in local/environment,
local/inventory, local/secrets and local/generated, local/private-patterns.txt (one regular expression per line, or the file named by
PRIVACY_PRIVATE_PATTERNS_FILE), and the operating system account and host name. The tracked .privacy-policy.json holds only generic
settings (forbidden terms, allowed public domains, standard ports). CI has none of the private values, so CI applies the generic rules only.
A line can carry the pragma "privacy:allow" followed by a reason for a reviewed generic example.
"""
import argparse
import getpass
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys

ALLOW_PRAGMA = "privacy:allow"
# Generated site mode (see main_checkout and generated_site_context): only for a branch that the tracked policy names as generated static output.
GENERATED = False
GENERATED_BUNDLE_EXTENSIONS = (".js", ".css")          # vendor bundles: minified code is full of dotted identifiers and number runs
GENERATED_BUNDLE_SKIP = ("ip-address", "domain-name")  # the generic address and domain rules only; every private value (local/) still applies
GENERATED_BARE_FILES = (".nojekyll", "LICENSE")
GITLEAKS_VERSION = "8.30.1"
POLICY_FILE = ".privacy-policy.json"
# Tracked, generic policy: terms that must not appear (for example a provider name in the provider-neutral repository), domains that
# are fine to mention, standard protocol ports and the owner-approved public identifiers. It never holds a real environment value; those come from the local folder only.
DEFAULT_POLICY = {"approved_public": [], "forbidden_terms": [], "allowed_domains": [], "generated_site_branches": [], "generated_site_allowed_domains": [],
                  "generated_site_extensions": [], "standard_ports": [22, 53, 80, 123, 443, 853, 3306, 5432, 6379, 19132, 19133, 19999, 25565, 25575, 51820]}
POLICY = {k: list(v) for k, v in DEFAULT_POLICY.items()}  # the active policy of this run; load_policy always starts from DEFAULT_POLICY, never from a previous run's value

WELL_KNOWN_PUBLIC_ADDRESSES = {
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
}
ALLOWED_NETWORKS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",   # RFC 5737 documentation ranges
    "2001:db8::/32",                                         # RFC 3849 documentation range
    "10.0.0.0/24",                                           # the generic placeholder tunnel network used in examples and tests
)]
SYSTEMD_UNIT_SUFFIXES = (".service", ".socket", ".timer", ".target", ".mount", ".path")  # wg-quick@wg0.service is not an address
ALLOWED_EMAIL_SUFFIXES = ("@users.noreply.github.com", "noreply@github.com", "@example.com", "@example.org", "@example.net", "@example.invalid")  # noreply@github.com: the public committer address of a GitHub web merge

RULE_HELP = {
    "windows-user-path": "a local Windows path: use a placeholder such as <repo> or a relative path",
    "windows-absolute-path": "a local Windows path: use a relative path or a placeholder",
    "unc-path": "a network share path: remove it or use a placeholder",
    "unix-home-path": "a home directory path: use ~ or a placeholder such as <home>",
    "private-key": "key material: never commit it; keep it in the password manager or a root-only file on the host",
    "discord-webhook-url": "a Discord webhook URL (a secret): keep it in the untracked local/secrets and the root-only file on the host",
    "healthchecks-ping-url": "a ping URL (a secret): keep it in the untracked local/secrets and the root-only file on the host",
    "wireguard-key-line": "a WireGuard key: keys are generated on the host and never stored in the repository",
    "ip-address": "an address that is not a documentation range or a well-known public resolver: use 203.0.113.x or a placeholder",
    "ipv6-address": "an IPv6 address that is not a documentation address or a well-known public resolver: use 2001:db8::x",
    "mac-address": "a device identifier: remove it",
    "email-address": "an e-mail address: use the GitHub noreply address or an @example.com address",
    "local-timezone": "a local time zone name: write times in UTC",
    "provider-server-id": "a provider server identifier: use <server-id>",
    "server-id-url": "a provider panel address with a server id: use a placeholder",
    "private-identifier": "a value from your private patterns (an account, host, address or secret): replace it with a placeholder",
    "dizzy-file": "a protected file: it must never be staged or committed",
    "agent-or-instruction-file": "coding-agent, transcript or instruction files never belong in a repository",
    "local-only-folder": "local/, .local/ and .tools/ are private: they must stay out of git",
    "generated-artifact": "generated files (bytecode, caches, dependencies) are not published: add them to .gitignore",
    "real-env-file": "a real environment file: only *.example files may be committed",
    "unreviewable-artifact": "this file type cannot be reviewed as text or can hide metadata (archives, binaries, databases, keys, documents, photos)",
    "binary-needs-review": "a binary file that is not a checked diagram: convert it to a text format or review it by hand and extend the scanner",
    "force-added-ignored-file": "an ignored file was force-added: never bypass .gitignore, remove it from the index (git rm --cached)",
    "png-metadata": "the PNG carries metadata chunks: re-encode it without them (for example ffmpeg -map_metadata -1) and check again",
    "png-unreadable": "the PNG could not be parsed: re-render it",
    "forbidden-term": "a term this repository must not contain (see .privacy-policy.json): remove or generalise it",
    "domain-name": "a domain name that is not in the policy's allowed list: use example.com or a placeholder, real domains live in local/ only",
    "pattern-file-invalid": "a line of your private patterns file is not a valid regular expression",
    "related-repo-missing": "a repository listed in local/related-repos.txt does not exist: fix the path or remove the line",
}

_RE = re.compile
CONTENT_RULES = [
    ("windows-user-path", _RE(r"(?i)\b[A-Z]:[\\/]+(?:Users|Documents and Settings)[\\/]+[^\\/\s\"'<>]+"), None),
    ("windows-user-path", _RE(r"(?i)(?:^|[^A-Za-z0-9_.-])/[a-z]/Users/[A-Za-z0-9._-]+"), None),
    ("windows-absolute-path", _RE(r"(?i)(?:^|[\s\"'(=:,\[])[A-Z]:\\[A-Za-z0-9_.$ -]+\\"), None),
    ("unc-path", _RE(r"\\\\[A-Za-z0-9._-]{2,}\\[A-Za-z0-9$._-]+"), None),
    ("unix-home-path", _RE(r"(?:^|[^A-Za-z0-9_.-])/(?:home|Users)/[A-Za-z0-9._-]+"), None),
    ("private-key", _RE(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"), None),
    ("discord-webhook-url", _RE(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{15,}/[A-Za-z0-9_-]{30,}"), None),
    ("healthchecks-ping-url", _RE(r"https://hc-ping\.com/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), None),
    ("wireguard-key-line", _RE(r"(?i)\b(?:PrivateKey|PresharedKey)\s*=\s*[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]="), None),
    ("mac-address", _RE(r"(?i)(?<![0-9a-f:])[0-9a-f]{2}(?::[0-9a-f]{2}){5}(?![0-9a-f:])"), None),
    ("provider-server-id", _RE(r"(?i)\bvps-\d{4,}\b"), None),
    ("server-id-url", _RE(r"/vps/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"), None),
    ("local-timezone", _RE(r"\b(?:EST|EDT|CST|CDT|MST|MDT|PST|PDT|AKST|AKDT|HST|CET|CEST|EET|EEST|BST|IST|JST|KST|AEST|AEDT|NZST|NZDT)\b"), None),  # privacy:allow rule definition
    ("local-timezone", _RE(r"\b(?:America|Europe|Asia|Africa|Australia|Pacific|Atlantic|Indian|Antarctica)/[A-Z][A-Za-z_+-]+"), None),
]
RE_IPV4 = _RE(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
RE_IPV6 = _RE(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
DOMAIN_TLDS = "com|net|org|io|gg|dev|cloud|app|xyz|me|co|tv|info|eu|de|uk|ai|us|ca|nl|fr|online|site|tech|host"
RE_DOMAIN = _RE(r"(?i)(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:" + DOMAIN_TLDS + r")(?![\w-])")
RE_EMAIL = _RE(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

UNREVIEWABLE_EXT = {
    ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz", ".bz2", ".exe", ".dll", ".so", ".dylib", ".pdb", ".dmp", ".db",
    ".sqlite", ".sqlite3", ".pcap", ".pcapng", ".pem", ".key", ".p12", ".pfx", ".kdbx", ".crt", ".cer", ".der", ".jks",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods",
    ".jpg", ".jpeg", ".gif", ".webp", ".tif", ".tiff", ".heic", ".bmp", ".psd", ".svg",
    ".mp3", ".mp4", ".mkv", ".mov", ".wav", ".flv", ".log", ".bak", ".psk", ".jsonl",
}
PNG_ALLOWED_CHUNKS = {"IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "sBIT", "pHYs", "bKGD"}
AGENT_BASENAMES = {"claude.md", "agents.md", "gemini.md", "copilot-instructions.md"}
AGENT_NAME = re.compile(r"^(claude|agents|gemini)[._-].*\.md$")  # also variants and templates such as claude.example.md
AGENT_DIRS = (".claude/", ".copilot/", ".cursor/", ".agents/")
LOCAL_DIRS = ("local/", ".local/", ".tools/")
GENERATED_PARTS = ("__pycache__/", "node_modules/", ".venv/", ".egg-info/")


def local_forbidden_terms(repo):
    """Terms that must never be published but are themselves private (a provider, a private repository): one per line in the untracked local/forbidden-terms.txt.
    Listing them in the tracked policy would publish them. They are judged by exactly the same rule as the tracked terms. A missing file means none."""
    path = os.environ.get("PRIVACY_FORBIDDEN_TERMS_FILE") or os.path.join(repo, "local", "forbidden-terms.txt")
    return [line.strip() for line in _read(path).splitlines() if line.strip() and not line.strip().startswith("#")]


def load_policy(repo):
    """Read the tracked policy. A missing file means defaults; an unreadable or invalid one fails closed (RuntimeError). The untracked local list of forbidden terms is added."""
    path = os.path.join(repo, POLICY_FILE)
    policy = {k: list(v) for k, v in DEFAULT_POLICY.items()}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            raise RuntimeError(f"{POLICY_FILE} is not valid JSON")
        if not isinstance(data, dict):
            raise RuntimeError(f"{POLICY_FILE} must be a JSON object")
        for key in policy:
            if key in data:
                if not isinstance(data[key], list) or not all(isinstance(x, (str, int)) for x in data[key]):
                    raise RuntimeError(f"{POLICY_FILE}: {key} must be a list")
                policy[key] = list(data[key])
        unknown = set(data) - set(policy)
        if unknown:
            raise RuntimeError(f"{POLICY_FILE}: unknown setting")
    policy["forbidden_terms"] = policy["forbidden_terms"] + local_forbidden_terms(repo)
    return policy


class Finding:
    def __init__(self, path, line, rule):
        self.path, self.line, self.rule = path, line, rule

    def __str__(self):
        return f"{self.path}:{self.line}: {self.rule}" if self.line else f"{self.path}: {self.rule}"


def git(args, repo, check=True, raw=False):
    proc = subprocess.run(["git", "-C", repo] + args, capture_output=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed")
    return proc.stdout if raw else proc.stdout.decode("utf-8", "replace")


# ---------------------------------------------------------------------------------------------------------------- private values
SKIP_VALUES = {"true", "false", "yes", "no", "none", "null", "wg0", "eth0", "ssh-users", "su-allowed", "localhost", "example", "lower", "higher"}


class Pattern:
    """A compiled private pattern and a label naming its source (a file and key, never the value)."""

    def __init__(self, regex, label):
        self.regex, self.label = regex, label

    def search(self, text):
        return self.regex.search(text)


def _word(value):
    return re.compile(r"(?i)(?<![A-Za-z0-9])" + re.escape(value) + r"(?![A-Za-z0-9])")


def _address_or_prefix(value):
    """Patterns for an address, or for the network prefix of a CIDR (so any host inside it is caught)."""
    value = value.strip()
    out = []
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            if net.version == 4 and net.prefixlen <= 24:
                prefix = ".".join(str(net.network_address).split(".")[:3 if net.prefixlen > 16 else 2]) + "."
                out.append(re.compile(r"(?<![\d.])" + re.escape(prefix)))
            else:
                out.append(_word(str(net.network_address)))
        else:
            out.append(_word(str(ipaddress.ip_address(value))))
    except ValueError:
        if value.endswith(".") and re.fullmatch(r"[\d.]+", value):
            out.append(re.compile(r"(?<![\d.])" + re.escape(value)))
    return out


def _value_patterns(value):
    value = str(value).strip().strip("\"'")
    if len(value) < 5 or value.lower() in SKIP_VALUES or value in WELL_KNOWN_PUBLIC_ADDRESSES or re.fullmatch(r"\d{1,5}", value):
        return []
    pats = _address_or_prefix(value)
    return pats or [_word(value)]


class PortPattern(Pattern):
    """A non-standard assigned port: only matched where the text talks about ports, so unrelated numbers do not trigger it."""

    def __init__(self, port, label):
        super().__init__(re.compile(r"(?<![\d.])" + re.escape(str(port)) + r"(?!\d)"), label)
        self.context = re.compile(r"(?i)\b(?:port|tcp|udp|listen\w*|firewall|ufw|proto)\b|:" + re.escape(str(port)) + r"\b|" + re.escape(str(port)) + r"/(?:tcp|udp)")

    def search(self, text):
        return self.regex.search(text) and self.context.search(text)


# Presentation settings and generic names are not identifiers, but exemption is by SHAPE, not by key alone: a value under one of these keys is exempt only when it
# has the generic shape for that key. Anything that looks like an identifier (a run of four digits, a dot, a colon, an at sign, a URL) is still private
# wherever it appears, so a real value cannot be hidden by writing it under an exempt key.
PHRASE_TOKEN = re.compile(r"\(?(?:[A-Za-z]+(?:[-/][A-Za-z]+)*|\d{1,3}[A-Za-z]{0,3}%?)\)?,?")


class _Phrase:
    """Ordinary words (a label such as "Disk Write Latency (4K)"): letters, hyphenated or slashed words, and short numbers with a unit.
    A word that mixes letters and digits inside (host-9, vps57467), or has a dot, colon or at sign, is not ordinary and is never exempt."""

    @staticmethod
    def fullmatch(value):
        words = value.split()
        return 0 < len(value) <= 80 and bool(words) and all(PHRASE_TOKEN.fullmatch(w) for w in words)


PHRASE_SHAPE = _Phrase()
COLUMN_SHAPE = re.compile(r"[a-z][a-z0-9_]{0,40}")  # a CSV column name: lower case letters, digits and underscores only
COMPONENT_SHAPE = re.compile(r"[a-z][a-z_-]{0,30}")
FINGERPRINT_SHAPE = re.compile(r"(?:[0-9A-Fa-f]{2}:){15,31}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64}|SHA256:[A-Za-z0-9+/]{43}")
VERSION_SHAPE = re.compile(r"\d{1,3}")
EXEMPT_SHAPES = (
    (lambda key: key in {"better", "label", "unit", "title", "description"}, PHRASE_SHAPE),
    (lambda key: key == "column" or key.endswith("_column"), COLUMN_SHAPE),
    (lambda key: key.endswith("_components"), COMPONENT_SHAPE),
    (lambda key: key.endswith("_fingerprint"), FINGERPRINT_SHAPE),  # a public key fingerprint is public by nature
    (lambda key: key == "schema_version", VERSION_SHAPE),
)
KEY_TYPE_PREFIXES = ("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")  # public key algorithm names inside an authorized_keys style line
STANDARD_ROOTS = {"usr", "etc", "var", "opt", "bin", "sbin", "lib", "lib64", "tmp", "run", "srv", "dev", "proc", "sys", "mnt", "boot"}
HOME_NAME = re.compile(r"(?i)/(?:home|users)/([A-Za-z0-9._-]{3,})")
LOCAL_VALUE_DIRS = ("environment", "inventory", "secrets", "generated")
LOCAL_VALUE_EXT = {".yml", ".yaml", ".json", ".env", ".url", ".txt", ".conf", ".ini", ""}


def _exempt(key, value):
    return any(applies(key) and shape.fullmatch(value) for applies, shape in EXEMPT_SHAPES)


def _identifying(token, dotted=True):
    """A piece of a longer value that would identify something on its own (a dotted name counts unless it is a path segment, where file names are generic)."""
    return len(token) >= 5 and token.lower() not in SKIP_VALUES and not token.lower().startswith(KEY_TYPE_PREFIXES) and (
        bool(re.search(r"\d", token)) or "@" in token or len(token) >= 16 or (dotted and "." in token and bool(re.search(r"[A-Za-z]", token))))


def _derive(key, value, label, standard_ports, inline=False):
    """Patterns for one value found in a local file. Inline lists and mappings are split into their elements; a value that is a phrase also yields
    patterns for the identifying words inside it, so that a real value mixed into otherwise generic text is still caught on its own."""
    value = value.strip().strip("\"'")
    if not value or value.startswith(("$", "<", "#")) or _exempt(key, value):
        return []
    if value.startswith(("[", "{")) and not inline:
        pats = []
        for piece in re.split(r"[\[\]{},]", value):
            piece = piece.split(": ", 1)[-1].strip().strip("\"'")
            pats.extend(_derive(key, piece, label, standard_ports, inline=True))
        return pats
    pats = []
    if re.fullmatch(r"\d{2,5}", value) and "port" in key.lower():
        if int(value) not in {int(p) for p in standard_ports}:
            pats.append(PortPattern(value, label))
        return pats
    if value.startswith("/"):
        first = value.strip("/").split("/", 1)[0].lower()
        for m in HOME_NAME.finditer(value):  # an account name inside a home directory path
            pats.append(Pattern(_word(m.group(1)), label + " (path part)"))
        for segment in value.split("/"):  # a path segment that identifies something (a server or project name with digits) leaks on its own
            if _identifying(segment, dotted=False):
                pats.extend(Pattern(p, label + " (path part)") for p in _value_patterns(segment))
        if first in STANDARD_ROOTS or not first:
            return pats
    for p in _value_patterns(value):
        pats.append(Pattern(p, label))
    tokens = [t for t in re.split(r"[\s,;()\[\]{}\"']+", value) if t and t != value]
    for token in tokens:
        if _identifying(token):
            for p in _value_patterns(token):
                pats.append(Pattern(p, label + " (part)"))
    if "://" in value:  # a token inside a URL leaks on its own, without the rest of the URL
        for segment in re.split(r"[/?&=#]", value.split("://", 1)[1]):
            if len(segment) >= 16 and "." not in segment:
                pats.append(Pattern(_word(segment), label + " (url part)"))
    return pats


def _scalar_values(path, text):
    """(key, value) pairs of simple scalars in a local file: JSON, YAML (line based, no library needed) or KEY=VALUE text."""
    ext = os.path.splitext(path)[1].lower()
    out = []
    if ext == ".json":
        try:
            data = json.loads(text)
        except ValueError:
            return out

        def walk(node, key=""):
            if isinstance(node, dict):
                for k, v in node.items():
                    walk(v, str(k))
            elif isinstance(node, list):
                for v in node:
                    walk(v, key)
            elif isinstance(node, (str, int)) and not isinstance(node, bool):
                out.append((key, str(node)))
        walk(data)
        return out
    parent = ""
    for line in text.splitlines():
        line = line.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^\s*(?:-\s+)?([A-Za-z0-9_.-]+)\s*[:=]\s*(.+?)\s*(?:\s#.*)?$", line)
        if m and m.group(2).startswith("//"):  # a bare URL such as https://host/path, not a key and a value
            out.append(("", line.strip()))
            continue
        if m:
            out.append((m.group(1), m.group(2)))
            continue
        m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$", line)
        if m:
            parent = m.group(1)  # a list item below belongs to this key
            continue
        m = re.match(r"^\s*-\s+(.+?)\s*(?:\s#.*)?$", line)
        if m:
            out.append((parent, m.group(1)))
        elif ext in {".url", ".txt", ""}:
            out.append(("", line.strip()))
    return out


def local_value_patterns(local, standard_ports):
    """Patterns for every environment-specific value in local/environment, local/inventory, local/secrets and local/generated."""
    pats = []
    for sub_dir in LOCAL_VALUE_DIRS:
        root = os.path.join(local, sub_dir)
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                full = os.path.join(dirpath, name)
                if os.path.splitext(name)[1].lower() not in LOCAL_VALUE_EXT or name.startswith("."):
                    continue
                rel = os.path.relpath(full, os.path.dirname(local)).replace(os.sep, "/")
                for key, raw in _scalar_values(full, _read(full)):
                    pats.extend(_derive(key, raw, f"{rel} {key}".strip(), standard_ports))
    return pats


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def load_private_patterns(repo, problems):
    """Compile the private patterns. Never prints a value; problems collects Finding objects for invalid pattern lines."""
    pats = []
    if not os.environ.get("CI"):  # a CI runner's account and host name are generic words, not the owner's identity
        for label, name in (("operating system account", getpass.getuser()), ("operating system host name", socket.gethostname().split(".")[0])):
            if name and len(name) >= 3:
                pats.append(Pattern(_word(name), label))
    listed = os.environ.get("PRIVACY_PRIVATE_PATTERNS_FILE") or os.path.join(repo, "local", "private-patterns.txt")
    for n, line in enumerate(_read(listed).splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            pats.append(Pattern(re.compile(line), f"private patterns file line {n}"))
        except re.error:
            problems.append(Finding("(private patterns file)", n, "pattern-file-invalid"))
    pats.extend(local_value_patterns(os.path.join(repo, "local"), POLICY["standard_ports"]))
    pats.extend(related_repo_patterns(repo, problems))
    return pats


def related_repo_patterns(repo, problems):
    """Private values of sibling repositories. local/related-repos.txt (untracked) lists their paths, one per line (relative to this repository or
    absolute); their local/ values and private patterns are private here too, so a value that belongs to one repository cannot be published from another."""
    pats = []
    for n, line in enumerate(_read(os.path.join(repo, "local", "related-repos.txt")).splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        other = os.path.abspath(os.path.join(repo, line))
        if not os.path.isdir(other):
            problems.append(Finding("(related repos file)", n, "related-repo-missing"))
            continue
        label = f"related repository {n}"
        pats.extend(Pattern(p.regex, f"{label}: {p.label}") if isinstance(p, Pattern) and not isinstance(p, PortPattern) else p
                    for p in local_value_patterns(os.path.join(other, "local"), POLICY["standard_ports"]))
        for k, text in enumerate(_read(os.path.join(other, "local", "private-patterns.txt")).splitlines(), 1):
            text = text.strip()
            if text and not text.startswith("#"):
                try:
                    pats.append(Pattern(re.compile(text), f"{label} private patterns line {k}"))
                except re.error:
                    problems.append(Finding("(related repository patterns)", k, "pattern-file-invalid"))
    return pats


# ---------------------------------------------------------------------------------------------------------------- rules
def reportable_ip(text):
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or str(addr) in WELL_KNOWN_PUBLIC_ADDRESSES:
        return False
    return not any(addr in net for net in ALLOWED_NETWORKS if net.version == addr.version)


EXPLAIN = []  # labels of private sources that matched (filled only with --explain)


def scan_line(line, private, skip=()):
    """Return the ids of every rule that matches the line."""
    if ALLOW_PRAGMA in line:
        return []
    hits = []
    for rule_id, regex, _ in CONTENT_RULES:
        if regex.search(line) and rule_id not in hits:
            hits.append(rule_id)
    if any(reportable_ip(m.group(0)) for m in RE_IPV4.finditer(line)):
        hits.append("ip-address")
    for m in RE_IPV6.finditer(line):
        cand = m.group(0)
        if cand.count(":") >= 2 and reportable_ip(cand):
            hits.append("ipv6-address")
            break
    for m in RE_EMAIL.finditer(line):
        if not m.group(0).lower().endswith(ALLOWED_EMAIL_SUFFIXES + SYSTEMD_UNIT_SUFFIXES):
            hits.append("email-address")
            break
    for m in RE_DOMAIN.finditer(line):
        host = m.group(0).lower()
        if not any(host == d.lower() or host.endswith("." + d.lower()) for d in POLICY["allowed_domains"]):
            hits.append("domain-name")
            break
    for term in POLICY["forbidden_terms"]:
        if re.search(r"(?i)(?<![A-Za-z0-9])" + re.escape(str(term)) + r"(?![A-Za-z0-9])", line):
            hits.append("forbidden-term")
            break
    if private:
        stripped = line
        for ok in POLICY["approved_public"]:  # owner-approved public identifiers (the brand and handle) are not private
            stripped = re.sub(re.escape(str(ok)), " ", stripped, flags=re.I)
        matched = [p for p in private if p.search(stripped)]
        if matched:
            hits.append("private-identifier")
            if EXPLAIN is not None:
                EXPLAIN.extend(p.label for p in matched)
    return [h for h in hits if h not in skip]


def generated_path_ok(path):
    """Generated site output is static files only: a known web asset type, never source, scripts, workflows or configuration."""
    base = path.rsplit("/", 1)[-1]
    if base in GENERATED_BARE_FILES:
        return True
    return os.path.splitext(base)[1].lower() in [e.lower() for e in POLICY.get("generated_site_extensions", [])]


def main_checkout(repo):
    """The main working tree when `repo` is a linked worktree of another checkout, else None."""
    common = git(["rev-parse", "--path-format=absolute", "--git-common-dir"], repo).strip().rstrip("/" + chr(92))
    if os.path.basename(common) != ".git":
        return None
    home = os.path.dirname(common)
    return None if os.path.samefile(home, repo) else home


def generated_site_context(repo):
    """(home, policy) when `repo` is a linked worktree whose branch the main checkout's tracked policy declares as generated site output. The
    policy and the ignored private values then come from the main checkout, because an orphan site tree has neither. A branch name alone does
    nothing: the policy of the main checkout must declare it, and the main checkout itself is always scanned in the normal, strict mode."""
    home = main_checkout(repo)
    if not home:
        return None
    policy = load_policy(home)
    branch = git(["symbolic-ref", "--short", "-q", "HEAD"], repo, check=False).strip()
    return (home, policy) if branch and branch in policy["generated_site_branches"] else None


def is_generated_tip(repo, sha):
    """True when `sha` is the tip of a branch that the policy declares as generated site output (the pre-push scan runs in the main checkout)."""
    for branch in POLICY.get("generated_site_branches", []):
        tip = git(["rev-parse", "--verify", "-q", "--end-of-options", f"refs/heads/{branch}^{{commit}}"], repo, check=False).strip()
        if tip and tip == sha:
            return True
    return False


def png_chunks(data):
    """Chunk type names of a PNG, or None when it is not a well-formed PNG."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    i, kinds = 8, []
    while i + 8 <= len(data):
        length, = struct.unpack(">I", data[i:i + 4])
        kind = data[i + 4:i + 8].decode("latin-1")
        kinds.append(kind)
        i += 12 + length
        if kind == "IEND":
            return kinds if i == len(data) else None
    return None


def path_findings(path, private):
    out = []
    lower = path.lower()
    base = lower.rsplit("/", 1)[-1]
    if "dizzy" in lower:
        out.append("dizzy-file")
    if base in AGENT_BASENAMES or AGENT_NAME.match(base) or base.endswith(".instructions.md") or any(("/" + lower).find("/" + d) >= 0 for d in AGENT_DIRS):
        out.append("agent-or-instruction-file")
    if lower.startswith(LOCAL_DIRS):
        out.append("local-only-folder")
    if any(part in lower for part in GENERATED_PARTS) or lower.endswith((".pyc", ".pyo")):
        out.append("generated-artifact")
    if base == ".env" or (base.startswith(".env.") and base != ".env.example"):
        out.append("real-env-file")
    ext = os.path.splitext(base)[1]
    if ext in UNREVIEWABLE_EXT:
        out.append("unreviewable-artifact")
    for rule in scan_line(path, private):
        out.append("path:" + rule)
    return out


def scan_file(path, data, private):
    """Findings for one file version (its path and its content). The policy file itself names the forbidden terms, so it is not
    checked against them."""
    if path != POLICY_FILE:
        return _scan_file(path, data, private)
    saved_terms, saved_domains = POLICY["forbidden_terms"], POLICY["allowed_domains"]
    POLICY["forbidden_terms"] = []
    POLICY["allowed_domains"] = saved_domains + POLICY.get("generated_site_allowed_domains", [])
    try:
        return _scan_file(path, data, private)
    finally:
        POLICY["forbidden_terms"], POLICY["allowed_domains"] = saved_terms, saved_domains


def _scan_file(path, data, private):
    """Findings for one file version (its path and its content)."""
    out = [Finding(path, 0, r) for r in path_findings(path, private)]
    if GENERATED and not generated_path_ok(path):
        out.append(Finding(path, 0, "generated-site-unexpected-file"))
    if path.lower().endswith(".png"):
        chunks = png_chunks(data)
        if chunks is None:
            out.append(Finding(path, 0, "png-unreadable"))
        else:
            for kind in sorted(set(chunks) - PNG_ALLOWED_CHUNKS):
                out.append(Finding(path, 0, "png-metadata"))
                break
        return out  # compressed pixel data is not text
    if b"\0" in data[:8000]:
        if not any(f.rule == "unreviewable-artifact" for f in out):
            out.append(Finding(path, 0, "binary-needs-review"))
        return out
    text = data.decode("utf-8", "replace")
    skip = GENERATED_BUNDLE_SKIP if GENERATED and path.lower().endswith(GENERATED_BUNDLE_EXTENSIONS) else ()
    for n, line in enumerate(text.split("\n"), 1):
        for rule in scan_line(line, private, skip):
            out.append(Finding(path, n, rule))
    return out


# ---------------------------------------------------------------------------------------------------------------- modes
def scan_tree(repo, private):
    names = git(["ls-files", "--cached", "--others", "--exclude-standard", "-z"], repo, raw=True).decode("utf-8", "replace").split("\0")
    out, files = [], 0
    for rel in sorted(n for n in names if n):
        full = os.path.join(repo, rel)
        if not os.path.isfile(full):
            continue
        files += 1
        with open(full, "rb") as fh:
            out.extend(scan_file(rel, fh.read(), private))
    out.extend(force_added(repo))
    return files, out


def force_added(repo):
    names = git(["ls-files", "--cached", "-i", "--exclude-standard", "-z"], repo, raw=True).decode("utf-8", "replace").split("\0")
    return [Finding(n, 0, "force-added-ignored-file") for n in names if n]


def scan_staged(repo, private):
    entries = git(["ls-files", "--cached", "-s", "-z"], repo, raw=True).decode("utf-8", "replace").split("\0")
    out, files = [], 0
    for entry in entries:
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, obj, _stage = meta.split()
        if mode == "160000":
            continue  # a submodule pointer has no content here
        data = git(["cat-file", "blob", obj], repo, raw=True)
        files += 1
        out.extend(scan_file(path, data, private))
    out.extend(force_added(repo))
    return files, out


def scan_pushed(repo, sha, private):
    resolved = git(["rev-parse", "--verify", "--end-of-options", sha + "^{commit}"], repo).strip()
    listing = git(["rev-list", "--objects", resolved, "--not", "--remotes"], repo)
    objs = []
    for line in listing.splitlines():
        oid, _, path = line.partition(" ")
        if path:
            objs.append((oid, path))
    out, files, seen = [], 0, set()
    for oid, path in objs:
        if oid in seen:
            continue
        seen.add(oid)
        kind = git(["cat-file", "-t", oid], repo).strip()
        if kind != "blob":
            continue
        files += 1
        out.extend(scan_file(path, git(["cat-file", "blob", oid], repo, raw=True), private))
    return files, out


# ---------------------------------------------------------------------------------------------------------------- gitleaks
def gitleaks_path(tools):
    base = os.path.join(tools, ".local", "tools", "gitleaks", "gitleaks")
    for cand in (base, base + ".exe"):
        if os.path.isfile(cand):
            return cand
    return None


def run_gitleaks(tools, repo, args, cwd=None):
    exe = gitleaks_path(tools)
    if not exe:
        raise RuntimeError("gitleaks is missing: run scripts/install-tools.sh")
    cmd = [exe] + args + ["--redact", "--verbose", "--no-banner", "--config", os.path.join(tools, ".gitleaks.toml"), "--exit-code", "3"]
    proc = subprocess.run(cmd, cwd=cwd or repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout.decode("utf-8", "replace"))
    if proc.returncode == 0:
        print("gitleaks: no leaks found")
        return 0
    if proc.returncode == 3:
        for line in text.splitlines():  # the output is already redacted; keep only locations and rule ids
            if re.match(r"\s*(RuleID|File|Line|Commit):", line):
                print("gitleaks " + line.strip())
        return 1
    raise RuntimeError("gitleaks did not complete")


def gitleaks_on_publication_set(tools, repo):
    """Gitleaks over a temporary copy of exactly the publication set, so ignored files (bytecode, caches) cannot cause findings."""
    import shutil
    import tempfile
    names = git(["ls-files", "--cached", "--others", "--exclude-standard", "-z"], repo, raw=True).decode("utf-8", "replace").split("\0")
    scratch_root = os.path.join(tools, ".local", "tmp")
    os.makedirs(scratch_root, exist_ok=True)
    scratch = tempfile.mkdtemp(dir=scratch_root)
    try:
        for rel in (n for n in names if n):
            src = os.path.join(repo, rel)
            if os.path.isfile(src):
                dst = os.path.join(scratch, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(src, dst)
        return run_gitleaks(tools, repo, ["dir", "."], cwd=scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def report(files, findings):
    for f in findings:
        print(f)
    print(f"project rules: {files} files scanned, {len(findings)} finding(s)")
    if findings:
        print("how to fix (each rule id above):", file=sys.stderr)
        for rule in sorted({f.rule.replace("path:", "") for f in findings}):
            print(f"  {rule}: {RULE_HELP.get(rule, 'see the development documentation')}", file=sys.stderr)
        print("  a reviewed generic example can carry the comment 'privacy:allow <reason>' on its line", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--pushed", metavar="SHA")
    ap.add_argument("--history", nargs="+", metavar="SHA")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--tools", help="checkout that holds .gitleaks.toml and .local/tools (default: the scanned repository)")
    ap.add_argument("--no-gitleaks", action="store_true", help="project rules only (used by the unit tests)")
    ap.add_argument("--explain", action="store_true", help="also name the private source (file and key, never the value) behind private-identifier findings")
    args = ap.parse_args(argv)
    try:
        repo = git(["rev-parse", "--show-toplevel"], os.path.abspath(args.repo)).strip()
        tools = os.path.abspath(args.tools) if args.tools else repo
        global POLICY, GENERATED
        POLICY = load_policy(repo)
        GENERATED = False
        home = repo
        if args.history:
            return run_gitleaks(tools, repo, ["git", "--log-opts=" + " ".join(args.history), "."])
        site = None if args.pushed else generated_site_context(repo)
        if site:
            home, POLICY = site
            tools = os.path.abspath(args.tools) if args.tools else home
            GENERATED = True
        elif args.pushed:
            resolved = git(["rev-parse", "--verify", "--end-of-options", args.pushed + "^{commit}"], repo).strip()
            GENERATED = is_generated_tip(repo, resolved)
        if GENERATED:
            POLICY = dict(POLICY, allowed_domains=POLICY["allowed_domains"] + POLICY["generated_site_allowed_domains"])
        problems = []
        private = load_private_patterns(home, problems)
        if args.pushed:
            files, findings = scan_pushed(repo, args.pushed, private)
            scope = "file versions brought by the commits that no remote-tracking branch has yet" + ("" if files else " (none outstanding)")
        elif args.staged:
            files, findings = scan_staged(repo, private)
            scope = "the staged snapshot (exactly what a commit would contain)"
        else:
            files, findings = scan_tree(repo, private)
            scope = "the working tree: every tracked file as it is on disk (modified ones included) plus untracked files that are not ignored"
        findings = problems + findings
        if GENERATED:
            scope += " [generated site output: policy and private values from the main checkout, static web files only]"
        print("scope: " + scope)
        report(files, findings)
        if args.explain and EXPLAIN:
            for label in sorted(set(EXPLAIN)):
                print(f"private source matched: {label}", file=sys.stderr)
        leaks = 0
        if not args.pushed and not args.no_gitleaks:
            leaks = run_gitleaks(tools, repo, ["git", "--staged", "."]) if args.staged else gitleaks_on_publication_set(tools, repo)
        if findings or leaks:
            print("privacy scan FAILED", file=sys.stderr)
            return 1
        print("privacy scan passed")
        return 0
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"privacy scan FAILED (fail closed): {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
