import contextlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import privacy_scan as ps  # noqa: E402

# Reportable samples are built at run time so this file does not contain what the gate looks for.
IP_PUBLIC = "8.9." + "10.11"
IP_PRIVATE_NET = "172." + "16.4.9"     # a private-range address that is not the documented placeholder network
IPV6_PUBLIC = ":".join(["2a00", "1450", "4001", "81b", "0", "0", "0", "200e"])
EMAIL = "someone" + "@" + "corp.test"
TZ_ABBR = "M" + "ST"
WIN_PATH = "C:" + "\\Users\\someone\\project"
HOME_PATH = "/ho" + "me/someone/project"
DISCORD = "https://" + "discord.com/api/web" + "hooks/" + "1" * 18 + "/" + "a" * 40
HC_PING = "https://" + "hc-ping.com/" + "-".join(["a" * 8, "b" * 4, "c" * 4, "d" * 4, "e" * 12])
WG_KEY = "Private" + "Key = " + "A" * 43 + "="
NS_HOST = "www.w3" + ".org"                    # a standard markup address that generated pages carry
TRACKER = "cdn.tracker-" + "example.net"            # a third-party host that no policy list names
NOISY_HOST = ".".join(["details", "info", "host"])  # the kind of dotted identifier that minified code is full of


def rules(line, private=()):
    return ps.scan_line(line, list(private))


def png(extra_chunks=()):
    def chunk(kind, data=b""):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
    for kind, data in extra_chunks:
        out += chunk(kind, data)
    return out + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) + chunk(b"IEND")


class ContentRuleTests(unittest.TestCase):
    def setUp(self):
        # an explicit, minimal policy: the tests must not depend on which policy another test loaded
        self.saved_policy = ps.POLICY
        ps.POLICY = {"approved_public": [], "forbidden_terms": [], "allowed_domains": ["example.com"], "standard_ports": [22, 443]}

    def tearDown(self):
        ps.POLICY = self.saved_policy

    def test_each_generic_rule_fires(self):
        cases = {
            "windows-user-path": f"see {WIN_PATH}",
            "unix-home-path": f"cd {HOME_PATH}",
            "ip-address": f"host {IP_PUBLIC} here",
            "email-address": f"mail {EMAIL}",
            "local-timezone": f"at 10:00 {TZ_ABBR}",
            "discord-webhook-url": DISCORD,
            "healthchecks-ping-url": HC_PING,
            "wireguard-key-line": WG_KEY,
            "provider-server-id": "server vps-" + "12345",
            "server-id-url": "https://panel.example/vps/" + "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4 + "-x",
            "mac-address": "nic " + ":".join(["aa", "bb", "cc", "dd", "ee", "01"]),
            "private-key": "-----BEGIN " + "PRIVATE KEY-----",
        }
        for rule, line in cases.items():
            self.assertIn(rule, rules(line), rule)

    def test_ipv6_rule(self):
        self.assertIn("ipv6-address", rules("host " + IPV6_PUBLIC))
        self.assertEqual(rules("resolver 2606:4700:4700::1111 and loopback ::1 and doc 2001:db8::1"), [])

    def test_allowed_addresses_and_examples_do_not_fire(self):
        for line in ("203.0.113.9", "198.51.100.7", "192.0.2.1", "127.0.0.1", "0.0.0.0", "10.0.0.2", "10.0.0.0/24", "1.1.1.1", "8.8.4.4", "9.9.9.9",
                     "noreply user@users.noreply.github.com", "a@example.com", "After=wg-quick@wg0.service", "UTC", "version 7.0.0-48", "12:30:45"):
            self.assertEqual(rules(line), [], line)

    def test_a_real_private_network_address_is_reported(self):
        self.assertIn("ip-address", rules("tunnel " + IP_PRIVATE_NET))

    def test_pragma_allows_a_reviewed_line(self):
        self.assertEqual(rules(f"host {IP_PUBLIC}  # privacy:allow generic example"), [])

    def test_private_patterns_and_approved_public_identifiers(self):
        import re
        private = [ps.Pattern(re.compile(r"(?i)(?<![A-Za-z0-9])alice(?![A-Za-z0-9])"), "test")]
        self.assertEqual(rules("owner alice here", private), ["private-identifier"])
        self.assertEqual(rules("alicexyz and aliceland", private), [])  # whole words only
        word = "lu" + "una"  # the approved public handle starts with this word; the bare word alone is private
        ps.POLICY["approved_public"] = [word.capitalize() + "VR"]
        private = [ps.Pattern(re.compile(r"(?i)(?<![A-Za-z0-9])" + word + r"(?![A-Za-z0-9])"), "test")]
        self.assertEqual(rules("handle " + word.capitalize() + "VR is public", private), [])  # approved public identifier
        self.assertEqual(rules("account " + word, private), ["private-identifier"])


class FileRuleTests(unittest.TestCase):
    def kinds(self, path, data=b"text\n", private=()):
        return [f.rule for f in ps.scan_file(path, data, list(private))]

    def test_path_rules(self):
        self.assertIn("dizzy-file", self.kinds("docs/Dizzy-notes.md"))
        for p in ("CLAUDE.md", "CLAUDE.example.md", "templates/local/Claude.template.md", "AGENTS.local.md", "docs/.claude/x.md", "a/copilot-instructions.md", "a/b.instructions.md", ".cursor/rules"):
            self.assertIn("agent-or-instruction-file", self.kinds(p), p)
        for p in ("local/server.env", ".local/tools/x", ".tools/a"):
            self.assertIn("local-only-folder", self.kinds(p), p)
        for p in ("a/b/__pycache__/x.cpython-310.pyc", "node_modules/a/b.js", "x.pyc"):
            self.assertIn("generated-artifact", self.kinds(p), p)
        self.assertIn("real-env-file", self.kinds(".env"))
        self.assertIn("real-env-file", self.kinds("deploy/.env.production"))
        self.assertNotIn("real-env-file", self.kinds(".env.example"))
        for p in ("a.zip", "a.exe", "a.sqlite", "k.pem", "a.pdf", "photo.jpg", "x.log"):
            self.assertIn("unreviewable-artifact", self.kinds(p), p)

    def test_png_metadata_is_checked(self):
        self.assertEqual(self.kinds("docs/assets/d.png", png()), [])
        self.assertEqual(self.kinds("docs/assets/d.png", png([(b"pHYs", struct.pack(">IIB", 1, 1, 1))])), [])
        for kind in (b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME", b"iCCP"):
            self.assertIn("png-metadata", self.kinds("d.png", png([(kind, b"x")])), kind)
        self.assertIn("png-unreadable", self.kinds("d.png", b"not a png"))
        self.assertIn("png-unreadable", self.kinds("d.png", png() + b"trailing"))

    def test_unknown_binary_needs_review_and_text_is_scanned_per_line(self):
        self.assertIn("binary-needs-review", self.kinds("tool.bin", b"\x00\x01\x02data"))
        found = ps.scan_file("a.md", ("ok\n" + f"host {IP_PUBLIC}\n").encode(), [])
        self.assertEqual([(f.line, f.rule) for f in found], [(2, "ip-address")])

    def test_findings_never_contain_the_matched_text(self):
        secret_text = f"mail {EMAIL} and {IP_PUBLIC} and {WIN_PATH} and {DISCORD}"
        for f in ps.scan_file("a.md", secret_text.encode(), []):
            shown = str(f)
            for needle in (EMAIL, IP_PUBLIC, "someone", DISCORD):
                self.assertNotIn(needle, shown)


def run_git(repo, *args, env=None):
    e = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, **(env or {}))
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, env=e, check=True).stdout


CGNAT = "100.64." + "1.2"  # shared address space: not a documentation range, so it must be treated as private
PRIVATE_V4 = "10.9." + "8.7"


class GitModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        run_git(self.repo, "init", "-q", "-b", "main")
        run_git(self.repo, "config", "user.name", "Test")
        run_git(self.repo, "config", "user.email", "t@users.noreply.github.com")
        run_git(self.repo, "config", "commit.gpgsign", "false")
        os.environ["PRIVACY_PRIVATE_PATTERNS_FILE"] = os.devnull
        self.addCleanup(lambda: os.environ.pop("PRIVACY_PRIVATE_PATTERNS_FILE", None))

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def rules_of(self, findings):
        return sorted({f.rule for f in findings})

    def test_staged_scan_reads_the_index_not_the_working_tree(self):
        self.write("a.md", "clean\n")
        run_git(self.repo, "add", "a.md")
        self.write("a.md", f"dirty {IP_PUBLIC}\n")  # only in the working tree
        _, findings = ps.scan_staged(self.repo, [])
        self.assertEqual(findings, [])
        run_git(self.repo, "add", "a.md")
        _, findings = ps.scan_staged(self.repo, [])
        self.assertEqual(self.rules_of(findings), ["ip-address"])

    def test_tree_scan_covers_untracked_files_but_not_ignored_ones(self):
        self.write(".gitignore", "ignored.md\n")
        self.write("ignored.md", f"{IP_PUBLIC}\n")
        self.write("new.md", f"{IP_PUBLIC}\n")
        files, findings = ps.scan_tree(self.repo, [])
        self.assertEqual([f.path for f in findings], ["new.md"])

    def test_force_added_ignored_file_is_refused(self):
        self.write(".gitignore", "secret.md\n")
        self.write("secret.md", "harmless\n")
        run_git(self.repo, "add", "-f", "secret.md")
        _, findings = ps.scan_staged(self.repo, [])
        self.assertIn("force-added-ignored-file", self.rules_of(findings))

    def test_pushed_scan_includes_a_file_that_a_later_commit_removes(self):
        self.write("leak.md", f"{IP_PUBLIC}\n")
        run_git(self.repo, "add", "leak.md")
        run_git(self.repo, "commit", "-q", "-m", "x")
        run_git(self.repo, "rm", "-q", "leak.md")
        run_git(self.repo, "commit", "-q", "-m", "y")
        head = run_git(self.repo, "rev-parse", "HEAD").strip()
        _, findings = ps.scan_pushed(self.repo, head, [])
        self.assertEqual([f.path for f in findings], ["leak.md"])  # the final tree is clean, the history is not

    def test_pushed_scan_skips_what_a_remote_tracking_branch_already_has(self):
        self.write("a.md", f"{IP_PUBLIC}\n")
        run_git(self.repo, "add", "a.md")
        run_git(self.repo, "commit", "-q", "-m", "x")
        head = run_git(self.repo, "rev-parse", "HEAD").strip()
        run_git(self.repo, "update-ref", "refs/remotes/origin/main", head)
        _, findings = ps.scan_pushed(self.repo, head, [])
        self.assertEqual(findings, [])

    def test_private_values_are_read_from_the_local_folder(self):
        self.write("local/environment/host.env", "SERVER_NAME=" + "zebra-" + "node-9\n")
        problems = []
        private = ps.load_private_patterns(self.repo, problems)
        self.assertEqual(problems, [])
        self.assertEqual(rules("running on zebra-" + "node-9 now", private), ["private-identifier"])
        self.assertEqual(rules("nothing here", private), [])

    def test_generic_settings_in_local_files_do_not_become_private_values(self):
        lines = [
            "probes:",
            "  - label: Some Label",
            "    better: higher",
            "    target: 1.1.1.1",
            "agent_components:",
            "  - heartbeat",
            "agent_users:",
            "  - " + "zebra-" + "node-9",
        ]
        self.write("local/environment/vars.yml", "\n".join(lines) + "\n")
        problems = []
        private = ps.load_private_patterns(self.repo, problems)
        for text in ("a higher value", "Some Label", "dns 1.1.1.1", "the heartbeat component"):
            self.assertEqual(rules(text, private), [], text)
        self.assertEqual(rules("user zebra-" + "node-9", private), ["private-identifier"])  # a list item under an identifying key still counts

    def test_values_of_a_related_repository_are_private_here_too(self):
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        os.makedirs(os.path.join(other.name, "local", "environment"))
        with open(os.path.join(other.name, "local", "environment", "host.env"), "w") as fh:
            fh.write("SERVER_NAME=" + "zebra-" + "node-9\n")
        with open(os.path.join(other.name, "local", "private-patterns.txt"), "w") as fh:
            fh.write("(?i)\\bquagga-" + "panel\\b\n")
        self.write("local/related-repos.txt", other.name + "\n")
        problems = []
        private = ps.load_private_patterns(self.repo, problems)
        self.assertEqual(problems, [])
        self.assertEqual(rules("on zebra-" + "node-9", private), ["private-identifier"])
        self.assertEqual(rules("the quagga-" + "panel", private), ["private-identifier"])
        self.write("local/related-repos.txt", os.path.join(other.name, "missing") + "\n")
        problems = []
        ps.load_private_patterns(self.repo, problems)
        self.assertEqual([x.rule for x in problems], ["related-repo-missing"])  # a listed repository that is gone is a failure, not a silent pass

    def derive(self, lines):
        self.write("local/environment/vars.yml", "\n".join(lines) + "\n")
        problems = []
        private = ps.load_private_patterns(self.repo, problems)
        self.assertEqual(problems, [])
        return private

    def test_exempt_keys_never_hide_a_value_that_looks_like_an_identifier(self):
        host = "vps-" + "57467"
        node = "zebra-" + "node-9"
        url = "https://hooks." + "example.net/" + "a1b2c3d4e5f6a7b8c9d0"
        private = self.derive([
            f"label: {host}",
            f"title: Disk latency on {node}",
            f"description: see {url}",
            "better: " + CGNAT,
            f"agent_components: {node}",
            f"loss_column: host.{node}",
            f"key_fingerprint: {node}",
            f"unit: {node}",
        ])
        for text in (f"server {host}", f"on {node} now", url, "from " + CGNAT + " only", f"component {node}", f"column host.{node}"):
            self.assertIn("private-identifier", ps.scan_line(text, private), text.replace(host, "<h>").replace(node, "<n>"))

    def test_generic_values_under_exempt_keys_stay_exempt(self):
        private = self.derive([
            "label: Disk Write Latency (4K)", "better: lower", "unit: ms", "agent_components: heartbeat", "ts_column: ts_utc",
            "netdata_key_fingerprint: " + "6E155DC153906B73765A74A99DD4A74CECFA8F4F", "schema_version: 1",
        ])
        for text in ("Disk Write Latency (4K)", "lower is better", "heartbeat component", "ts_utc column", "6E155DC153906B73765A74A99DD4A74CECFA8F4F"):
            self.assertEqual(ps.scan_line(text, private), [], text)

    def test_a_real_value_inside_generic_text_is_caught_on_its_own(self):
        node = "zebra-" + "node-9"
        private = self.derive([f"note: Backup of {node} runs nightly"])
        self.assertIn("private-identifier", ps.scan_line(f"the {node}", private))
        self.assertEqual(ps.scan_line("Backup runs nightly", private), [])

    def test_a_bare_url_in_a_local_file_is_private_and_its_token_leaks_on_its_own(self):
        token = "".join(["q1w2", "e3r4", "t5y6", "u7i8", "o9p0"])  # assembled at run time so the scanners do not see a literal
        self.write("local/secrets/heartbeat.url", "https://hc-ping." + "example.net/" + token + "\n")
        problems = []
        private = ps.load_private_patterns(self.repo, problems)
        self.assertEqual(problems, [])
        self.assertIn("private-identifier", ps.scan_line("ping " + token, private))

    def test_inline_lists_and_paths_are_not_skipped(self):
        node = "zebra-" + "node-9"
        private = self.derive([f"allowed: [{PRIVATE_V4}, {node}]", f"data_dir: /srv/{node}/data", "log_dir: /var/log/app", f"home: /home/{'quagga' + 'user'}/work"])
        self.assertIn("private-identifier", ps.scan_line(f"from {node}", private))
        self.assertIn("private-identifier", ps.scan_line("path /home/" + "quagga" + "user/x", private))
        self.assertEqual(ps.scan_line("see /var/log/app", private), [])  # a standard system path is generic

    def test_os_account_and_host_name_rules_are_skipped_on_ci_runners(self):
        os.environ["CI"] = "true"
        self.addCleanup(lambda: os.environ.pop("CI", None))
        self.assertEqual(ps.load_private_patterns(self.repo, []), [])
        os.environ.pop("CI")
        self.assertTrue(ps.load_private_patterns(self.repo, []))  # on a developer machine they are active

    def test_invalid_private_pattern_is_reported_without_echoing_it(self):
        listing = os.path.join(self.repo, "patterns.txt")
        with open(listing, "w") as fh:
            fh.write("(unclosed\n")
        os.environ["PRIVACY_PRIVATE_PATTERNS_FILE"] = listing
        problems = []
        ps.load_private_patterns(self.repo, problems)
        self.assertEqual([p.rule for p in problems], ["pattern-file-invalid"])
        self.assertNotIn("unclosed", str(problems[0]))

    def test_missing_gitleaks_fails_closed_with_exit_code_2(self):
        self.write("a.md", "clean\n")
        run_git(self.repo, "add", "a.md")
        code = ps.main(["--repo", self.repo, "--tools", self.repo, "--staged"])
        self.assertEqual(code, 2)

    def test_exit_codes_with_project_rules_only(self):
        self.write("a.md", "clean\n")
        self.assertEqual(ps.main(["--repo", self.repo, "--no-gitleaks"]), 0)
        self.write("b.md", f"{IP_PUBLIC}\n")
        self.assertEqual(ps.main(["--repo", self.repo, "--no-gitleaks"]), 1)


class CoverageMatrixTests(unittest.TestCase):
    """Which scan sees which kind of change. Working-tree scan = every cached and untracked file as it is on disk; staged scan = exactly the index.
    The commit hook and the preflight run the staged scan, the preflight and CI also run the working-tree scan, and the push hook scans the commits,
    so every combination below is seen by at least one of them. Canaries are synthetic and built at run time."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        run_git(self.repo, "init", "-q", "-b", "main")
        run_git(self.repo, "config", "user.name", "Test")
        run_git(self.repo, "config", "user.email", "t@users.noreply.github.com")
        run_git(self.repo, "config", "commit.gpgsign", "false")
        os.environ["PRIVACY_PRIVATE_PATTERNS_FILE"] = os.devnull
        self.addCleanup(lambda: os.environ.pop("PRIVACY_PRIVATE_PATTERNS_FILE", None))
        self.write("base.md", "clean\n")
        self.write("other.md", "also clean\n")
        run_git(self.repo, "add", "-A")
        run_git(self.repo, "commit", "-q", "-m", "base")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def private(self):
        problems = []
        pats = ps.load_private_patterns(self.repo, problems)
        self.assertEqual(problems, [])
        return pats

    def tree(self, private=()):
        files, findings = ps.scan_tree(self.repo, list(private))
        return files, sorted({(f.path, f.rule) for f in findings})

    def staged(self, private=()):
        files, findings = ps.scan_staged(self.repo, list(private))
        return files, sorted({(f.path, f.rule) for f in findings})

    def both(self, private=()):
        return sorted(set(self.tree(private)[1]) | set(self.staged(private)[1]))

    def test_a_new_untracked_file_is_seen_by_the_tree_scan_only(self):
        self.write("new.md", f"host {IP_PUBLIC}\n")
        self.assertEqual(self.tree()[1], [("new.md", "ip-address")])
        self.assertEqual(self.staged()[1], [])  # not in the index yet

    def test_a_new_staged_file_is_seen_by_both(self):
        self.write("new.md", f"host {IP_PUBLIC}\n")
        run_git(self.repo, "add", "new.md")
        self.assertEqual(self.tree()[1], [("new.md", "ip-address")])
        self.assertEqual(self.staged()[1], [("new.md", "ip-address")])

    def test_a_modified_tracked_file_is_seen_by_the_tree_scan_while_unstaged(self):
        self.write("base.md", f"host {IP_PUBLIC}\n")
        self.assertEqual(self.tree()[1], [("base.md", "ip-address")])
        self.assertEqual(self.staged()[1], [])  # the index still holds the clean version

    def test_a_modified_tracked_file_is_seen_by_both_once_staged(self):
        self.write("base.md", f"host {IP_PUBLIC}\n")
        run_git(self.repo, "add", "base.md")
        self.assertEqual(self.tree()[1], [("base.md", "ip-address")])
        self.assertEqual(self.staged()[1], [("base.md", "ip-address")])

    def test_a_secret_staged_and_then_removed_from_the_working_copy_is_still_caught_by_the_staged_scan(self):
        self.write("base.md", f"host {IP_PUBLIC}\n")
        run_git(self.repo, "add", "base.md")
        self.write("base.md", "clean again\n")  # the working copy looks fine, the commit would not be
        self.assertEqual(self.tree()[1], [])
        self.assertEqual(self.staged()[1], [("base.md", "ip-address")])
        self.assertEqual(self.both(), [("base.md", "ip-address")])  # what the preflight and the hooks combine

    def test_a_clean_staged_file_modified_afterwards_is_caught_by_the_tree_scan(self):
        self.write("base.md", "staged clean\n")
        run_git(self.repo, "add", "base.md")
        self.write("base.md", f"host {IP_PUBLIC}\n")
        self.assertEqual(self.staged()[1], [])
        self.assertEqual(self.tree()[1], [("base.md", "ip-address")])

    def test_a_deleted_tracked_file_is_not_scanned_and_does_not_break_the_scans(self):
        self.write("gone.md", f"host {IP_PUBLIC}\n")
        run_git(self.repo, "add", "gone.md")
        run_git(self.repo, "commit", "-q", "-m", "add gone")
        os.remove(os.path.join(self.repo, "gone.md"))
        files, found = self.tree()
        self.assertEqual(found, [])  # unstaged deletion: nothing on disk to scan
        run_git(self.repo, "rm", "-q", "--cached", "gone.md")
        self.assertEqual(self.staged()[1], [])  # staged deletion: not in the index
        # the old content is still in history, which the push and history scans cover
        head = run_git(self.repo, "rev-parse", "HEAD").strip()
        _, hist = ps.scan_pushed(self.repo, head, [])
        self.assertIn("ip-address", {f.rule for f in hist})

    def test_a_renamed_file_is_reported_under_its_new_path(self):
        self.write("old.md", f"host {IP_PUBLIC}\n")
        run_git(self.repo, "add", "old.md")
        run_git(self.repo, "commit", "-q", "-m", "add old")
        run_git(self.repo, "mv", "old.md", "renamed.md")
        self.assertEqual(self.staged()[1], [("renamed.md", "ip-address")])
        self.assertEqual(self.tree()[1], [("renamed.md", "ip-address")])

    def test_private_values_and_tokens_in_modified_tracked_files_are_caught(self):
        node = "zebra-" + "node-9"
        self.write("local/environment/host.env", f"SERVER_NAME={node}\n")
        private = self.private()
        self.write("base.md", f"runs on {node}\n")
        self.write("other.md", f"hook {DISCORD}\n")
        found = dict(self.tree(private)[1])
        self.assertEqual(found.get("base.md"), "private-identifier")
        self.assertIn("other.md", found)
        shown = repr(found)
        self.assertNotIn(node, shown)  # findings name rule and path, never the value

    def test_ignored_files_are_not_scanned_but_a_force_added_one_is_reported(self):
        self.write(".gitignore", "secret.txt\n")
        self.write("secret.txt", f"host {IP_PUBLIC}\n")
        run_git(self.repo, "add", ".gitignore")
        self.assertEqual(self.tree()[1], [])
        run_git(self.repo, "add", "-f", "secret.txt")
        rules_seen = {rule for _path, rule in self.both()}
        self.assertIn("force-added-ignored-file", rules_seen)
        self.assertIn("ip-address", rules_seen)

    def test_the_command_line_exits_non_zero_for_every_kind_of_change_and_zero_when_clean(self):
        script = os.path.join(os.path.dirname(__file__), "..", "privacy_scan.py")

        def cli(*extra):
            env = dict(os.environ, PRIVACY_PRIVATE_PATTERNS_FILE=os.devnull)
            return subprocess.run([sys.executable, "-I", script, "--repo", self.repo, "--no-gitleaks", *extra], capture_output=True, text=True, env=env)

        self.assertEqual(cli().returncode, 0)
        self.assertEqual(cli("--staged").returncode, 0)
        self.write("base.md", f"host {IP_PUBLIC}\n")  # modified, unstaged
        p = cli()
        self.assertEqual(p.returncode, 1)
        self.assertNotIn(IP_PUBLIC, p.stdout + p.stderr)
        self.assertEqual(cli("--staged").returncode, 0)
        run_git(self.repo, "add", "base.md")
        self.assertEqual(cli("--staged").returncode, 1)


class GeneratedSiteTests(unittest.TestCase):
    """Generated site output: a linked worktree on a branch that the tracked policy of the main checkout declares. The policy and the ignored
    private values then come from the main checkout; a branch name alone, or the main checkout itself, never relaxes anything."""

    POLICY = {"approved_public": ["Acme"], "forbidden_terms": [], "allowed_domains": ["example.com"], "generated_site_branches": ["pages"],
              "generated_site_allowed_domains": [NS_HOST], "generated_site_extensions": [".html", ".css", ".js", ".png"]}
    SVG = f'<svg xmlns="http://{NS_HOST}/2000/svg"></svg>\n'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.main = self.make_main("main", self.POLICY)
        self.pages_tree = os.path.join(self.tmp.name, "site")
        run_git(self.main, "worktree", "add", "-q", "--orphan", "-b", "pages", self.pages_tree)
        self.saved = (ps.POLICY, ps.GENERATED, os.environ.pop("PRIVACY_PRIVATE_PATTERNS_FILE", None))

    def tearDown(self):
        ps.POLICY, ps.GENERATED, patterns_file = self.saved
        if patterns_file is not None:
            os.environ["PRIVACY_PRIVATE_PATTERNS_FILE"] = patterns_file
        self.tmp.cleanup()

    def make_main(self, name, policy):
        repo = os.path.join(self.tmp.name, name)
        os.makedirs(os.path.join(repo, "local"))
        run_git(repo, "init", "-q", "-b", "main")
        run_git(repo, "config", "user.name", "Test")
        run_git(repo, "config", "user.email", "t@users.noreply.github.com")
        run_git(repo, "config", "commit.gpgsign", "false")
        self.put(repo, ".privacy-policy.json", json.dumps(policy))
        self.put(repo, "local/private-patterns.txt", "internal-host-\\d+\nAcme\n")  # a private value that only the main checkout knows
        self.put(repo, ".gitignore", "local/\n")
        run_git(repo, "add", ".privacy-policy.json", ".gitignore")
        run_git(repo, "commit", "-q", "-m", "policy")
        return repo

    def put(self, repo, name, text):
        path = os.path.join(repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def scan(self, repo, *args):
        run_git(repo, "add", "-A")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = ps.main(["--repo", repo, "--no-gitleaks"] + list(args))
        return rc, out.getvalue() + err.getvalue()

    def test_a_generated_page_passes_with_the_policy_of_the_main_checkout(self):
        self.put(self.pages_tree, "index.html", self.SVG)
        self.put(self.pages_tree, ".nojekyll", "")
        rc, text = self.scan(self.pages_tree, "--staged")
        self.assertEqual(rc, 0, text)
        self.assertIn("generated site output", text)

    def test_a_domain_outside_both_lists_is_still_a_finding(self):
        self.put(self.pages_tree, "index.html", f'<img src="https://{TRACKER}/x.png">\n')
        rc, text = self.scan(self.pages_tree, "--staged")
        self.assertEqual(rc, 1)
        self.assertIn("index.html:1: domain-name", text)

    def test_private_values_come_from_the_main_checkout(self):
        self.put(self.pages_tree, "index.html", "<p>internal-host-42</p>\n")
        rc, text = self.scan(self.pages_tree, "--staged")
        self.assertEqual(rc, 1)
        self.assertIn("private-identifier", text)

    def test_approved_public_names_come_from_the_main_policy(self):
        self.put(self.pages_tree, "index.html", "<p>Acme's tool</p>\n")  # matches a private pattern, but the policy approves the name
        rc, text = self.scan(self.pages_tree, "--staged")
        self.assertEqual(rc, 0, text)

    def test_only_static_web_files_are_accepted(self):
        self.put(self.pages_tree, "index.html", "<p>ok</p>\n")
        self.put(self.pages_tree, "LICENSE", "text\n")
        self.put(self.pages_tree, "roles/x.yml", "a: 1\n")
        self.put(self.pages_tree, "scripts/run.py", "print(1)\n")
        rc, text = self.scan(self.pages_tree, "--staged")
        self.assertEqual(rc, 1)
        self.assertIn("roles/x.yml: generated-site-unexpected-file", text)
        self.assertIn("scripts/run.py: generated-site-unexpected-file", text)
        self.assertNotIn("LICENSE:", text)
        self.assertNotIn("index.html:", text)

    def test_vendor_bundles_skip_only_the_generic_address_and_domain_rules(self):
        noisy = f'var a="{IP_PUBLIC}";b.{NOISY_HOST}=1;\n'
        self.put(self.pages_tree, "assets/bundle.js", noisy)
        rc, text = self.scan(self.pages_tree, "--staged")
        self.assertEqual(rc, 0, text)
        self.put(self.pages_tree, "index.html", noisy)  # the same text in a page is judged normally
        rc, text = self.scan(self.pages_tree, "--staged")
        self.assertEqual(rc, 1)
        self.assertIn("index.html:1: ip-address", text)
        self.put(self.pages_tree, "index.html", "<p>ok</p>\n")
        self.put(self.pages_tree, "assets/bundle.js", "var h='internal-host-7';\n")  # a private value is a finding everywhere
        rc, text = self.scan(self.pages_tree, "--staged")
        self.assertEqual(rc, 1)
        self.assertIn("assets/bundle.js:1: private-identifier", text)

    def test_local_forbidden_terms_are_judged_like_tracked_ones_without_being_tracked(self):
        repo = os.path.join(self.tmp.name, "with-local-terms")
        os.makedirs(os.path.join(repo, "local"))
        self.put(repo, ".privacy-policy.json", json.dumps({"forbidden_terms": ["tracked-term"], "approved_public": ["Acme"]}))
        self.put(repo, "local/forbidden-terms.txt", "# a comment\n\nlocal-term\nAcme-Private\n")
        policy = ps.load_policy(repo)
        self.assertEqual(policy["forbidden_terms"], ["tracked-term", "local-term", "Acme-Private"])
        saved = ps.POLICY
        ps.POLICY = policy
        try:
            for line in ("a local-term appears here", "x Local-Term y", "see Acme-Private"):  # the last one contains an approved public word and must still be found
                self.assertIn("forbidden-term", ps.scan_line(line, []), line)
            self.assertNotIn("forbidden-term", ps.scan_line("nothing special", []))
            self.assertNotIn("forbidden-term", ps.scan_line("xlocal-termy", []))  # whole words only, like the tracked terms
        finally:
            ps.POLICY = saved
        no_policy_file = os.path.join(self.tmp.name, "only-local")
        os.makedirs(os.path.join(no_policy_file, "local"))
        self.put(no_policy_file, "local/forbidden-terms.txt", "local-term\n")
        self.assertEqual(ps.load_policy(no_policy_file)["forbidden_terms"], ["local-term"])

    def test_a_loaded_policy_never_inherits_the_previous_run(self):
        # main() replaces the module-level policy for each scan; the next load must start from the built-in defaults, not from that leftover value.
        ps.POLICY = dict(ps.POLICY, generated_site_branches=["pages"], forbidden_terms=["leftover"], generated_site_extensions=[".html"])
        plain = self.make_main("plain-defaults", {"allowed_domains": ["example.com"]})
        loaded = ps.load_policy(plain)
        self.assertEqual(loaded["generated_site_branches"], [])
        self.assertEqual(loaded["forbidden_terms"], [])
        self.assertEqual(loaded["generated_site_extensions"], [])
        empty = os.path.join(self.tmp.name, "no-policy-file")
        os.makedirs(empty)
        self.assertEqual(ps.load_policy(empty)["generated_site_branches"], [])

    def test_a_branch_called_pages_enables_nothing_without_the_policy(self):
        plain = self.make_main("plain", {"allowed_domains": ["example.com"]})
        site = os.path.join(self.tmp.name, "plain-site")
        run_git(plain, "worktree", "add", "-q", "--orphan", "-b", "pages", site)
        self.put(site, "index.html", self.SVG)
        rc, text = self.scan(site, "--staged")
        self.assertEqual(rc, 1)
        self.assertIn("domain-name", text)
        self.assertNotIn("generated site output", text)

    def test_another_branch_in_a_linked_worktree_stays_strict(self):
        other = os.path.join(self.tmp.name, "feature")
        run_git(self.main, "worktree", "add", "-q", "-b", "feature", other)
        self.put(other, "index.html", self.SVG)
        rc, text = self.scan(other, "--staged")
        self.assertEqual(rc, 1)
        self.assertIn("domain-name", text)

    def test_the_main_checkout_itself_stays_strict(self):
        self.put(self.main, "index.html", self.SVG)
        rc, text = self.scan(self.main, "--staged")
        self.assertEqual(rc, 1)
        self.assertIn("index.html:1: domain-name", text)

    def test_the_policy_file_may_name_the_generated_site_domains(self):
        rc, text = self.scan(self.main, "--staged")
        self.assertEqual(rc, 0, text)  # the policy file itself lists the generated-site domains

    def test_a_pushed_site_commit_is_judged_as_generated_output_and_a_source_commit_is_not(self):
        self.put(self.pages_tree, "index.html", self.SVG)
        run_git(self.pages_tree, "add", "-A")
        run_git(self.pages_tree, "commit", "-q", "-m", "site")
        tip = run_git(self.pages_tree, "rev-parse", "HEAD").strip()
        rc, text = self.scan(self.main, "--pushed", tip)
        self.assertEqual(rc, 0, text)
        self.put(self.main, "index.html", self.SVG)
        run_git(self.main, "add", "-A")
        run_git(self.main, "commit", "-q", "-m", "source")
        rc, text = self.scan(self.main, "--pushed", run_git(self.main, "rev-parse", "HEAD").strip())
        self.assertEqual(rc, 1)
        self.assertIn("domain-name", text)


if __name__ == "__main__":
    unittest.main()
