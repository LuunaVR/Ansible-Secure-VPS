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


if __name__ == "__main__":
    unittest.main()
