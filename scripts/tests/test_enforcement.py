"""Verification of the enforcement requirements, one test per requirement, with synthetic canaries in throwaway repositories.
No real value is used: every sample is built at run time from fragments, so it never appears in this file, in git history or in logs."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, ".."))
import doctor  # noqa: E402
import privacy_scan as ps  # noqa: E402

TOOLS = os.path.join(ROOT, ".local", "tools", "gitleaks")
HAVE_TOOLS = os.path.isdir(TOOLS) and shutil.which("sh") is not None

# synthetic canaries (never real values)
IP_CANARY = "8.9." + "10.11"
HOST_CANARY = "zebra-" + "node-" + "9"
PORT_CANARY = "3" + "4567"
TOKEN_CANARY = "ghp_" + "R7qLm2XvB9tKz4NwH8sYcD3fJ6pGa1eUoTiV"
HOOK_ENV = {"PRIVACY_PRIVATE_PATTERNS_FILE": os.devnull}


def rename_with_retry(src, dst, attempts=20):
    for attempt in range(attempts):
        try:
            os.rename(src, dst)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.5)


class Fixture(unittest.TestCase):
    """A throwaway repository carrying this repository's real enforcement files."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = os.path.join(cls.tmp.name, "r")
        os.makedirs(cls.repo)
        for name in (".githooks", "scripts", ".gitleaks.toml", ".gitignore", ".privacy-policy.json"):
            src, dst = os.path.join(ROOT, name), os.path.join(cls.repo, name)
            if os.path.isdir(src):
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            elif os.path.exists(src):
                shutil.copy(src, dst)
        if os.path.isdir(TOOLS):
            os.makedirs(os.path.join(cls.repo, ".local", "tools"))
            shutil.copytree(TOOLS, os.path.join(cls.repo, ".local", "tools", "gitleaks"))
        cls.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, **HOOK_ENV)
        for args in (["init", "-q", "-b", "main"], ["config", "user.name", "T"], ["config", "user.email", "t@users.noreply.github.com"],
                     ["config", "commit.gpgsign", "false"]):
            cls.git(*args)

    @classmethod
    def tearDownClass(cls):
        os.chdir(ROOT)  # the throwaway folder cannot be removed while it is the working directory (Windows)
        cls.tmp.cleanup()

    @classmethod
    def git(cls, *args, check=True):
        p = subprocess.run(["git", "-C", cls.repo] + list(args), capture_output=True, text=True, env=cls.env)
        if check and p.returncode != 0:
            raise AssertionError(f"git {args} failed: {p.stderr}")
        return p

    def write(self, rel, text):
        path = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def sh(self, script, *args):
        return subprocess.run(["sh", os.path.join(self.repo, "scripts", script)] + list(args), cwd=self.repo, capture_output=True, text=True, env=self.env)

    def unstage_all(self):
        self.git("rm", "-r", "-q", "--cached", "--ignore-unmatch", ".", check=False)


class IgnoreRuleTests(Fixture):
    """Git ignore rules cover local configuration, credentials, secrets, diagnostic output and generated sensitive artifacts."""

    def test_sensitive_paths_are_ignored_and_tracked_content_is_not(self):
        os.chdir(self.repo)
        status, message = doctor.check_ignore_rules()
        self.assertEqual(status, doctor.PASS, message)

    def test_a_missing_ignore_rule_is_detected(self):
        saved = open(os.path.join(self.repo, ".gitignore"), encoding="utf-8").read()
        try:
            self.write(".gitignore", saved.replace("/local/", "/nothing-here/"))
            os.chdir(self.repo)
            status, message = doctor.check_ignore_rules()
            self.assertEqual(status, doctor.FAIL)
            self.assertIn("not ignored", message)
        finally:
            self.write(".gitignore", saved)

    def test_over_broad_ignore_rule_is_detected(self):
        saved = open(os.path.join(self.repo, ".gitignore"), encoding="utf-8").read()
        try:
            self.write(".gitignore", saved + "\ndocs/\n")
            os.chdir(self.repo)
            status, message = doctor.check_ignore_rules()
            self.assertEqual(status, doctor.FAIL)
            self.assertIn("wrongly ignored", message)
        finally:
            self.write(".gitignore", saved)


class StagedContentTests(Fixture):
    """Pre-commit scans the staged blobs, not the working tree; force-added and accidentally staged sensitive files are detected."""

    def tearDown(self):
        self.unstage_all()
        for name in ("a.md", "local", "server.key", ".env", "CLAUDE.md"):
            path = os.path.join(self.repo, name)
            if os.path.isdir(path):
                shutil.rmtree(path)
            elif os.path.exists(path):
                os.remove(path)

    @unittest.skipUnless(HAVE_TOOLS, "needs the installed tools")
    def test_a_secret_only_in_the_index_is_caught_although_the_working_tree_is_clean(self):
        self.write("a.md", f"canary {IP_CANARY}\n")
        self.git("add", "a.md")
        self.write("a.md", "clean now\n")   # the working copy no longer contains it
        p = self.sh("privacy-scan.sh", "--staged")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("a.md:1: ip-address", p.stdout)

    @unittest.skipUnless(HAVE_TOOLS, "needs the installed tools")
    def test_force_added_and_accidentally_staged_sensitive_files_are_refused(self):
        for rel in ("local/secrets/token.env", "server.key", ".env", "CLAUDE.md"):
            self.write(rel, "harmless synthetic content\n")
            self.git("add", "-f", rel)
        p = self.sh("privacy-scan.sh", "--staged")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        for rule in ("force-added-ignored-file", "local-only-folder", "real-env-file", "unreviewable-artifact", "agent-or-instruction-file"):
            self.assertIn(rule, p.stdout, rule)

    @unittest.skipUnless(HAVE_TOOLS, "needs the installed tools")
    def test_the_pre_commit_hook_blocks_a_staged_secret(self):
        self.git("config", "core.hooksPath", ".githooks")
        self.git("config", "commit.gpgsign", "true")
        self.git("config", "user.signingkey", "0" * 16)
        self.write("a.md", f"canary {IP_CANARY}\n")
        self.git("add", "a.md")
        p = self.git("commit", "-q", "-m", "docs: add file", check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn(IP_CANARY, p.stdout + p.stderr)
        self.git("config", "--unset", "core.hooksPath")


class IdentityScanningTests(Fixture):
    """Infrastructure identity scanning works from the untracked local folder, covers every value form, and keeps no value in tracked files."""

    def tearDown(self):
        shutil.rmtree(os.path.join(self.repo, "local"), ignore_errors=True)
        for n in ("doc.md",):
            if os.path.exists(os.path.join(self.repo, n)):
                os.remove(os.path.join(self.repo, n))

    def patterns(self):
        problems = []
        pats = ps.load_private_patterns(self.repo, problems)
        self.assertEqual(problems, [])
        return pats

    def test_values_in_every_local_file_form_are_private(self):
        ps.POLICY = ps.load_policy(self.repo)
        self.write("local/environment/host.yml", f"host: {HOST_CANARY}\nssh_port: {PORT_CANARY}\nweb_port: 443\nschema_version: 1\n")
        self.write("local/inventory/hosts.json", '{"all": {"address": "' + IP_CANARY + '"}}')
        self.write("local/secrets/hook.env", "HOOK_URL=https://example.com/" + TOKEN_CANARY + "\n")
        pats = self.patterns()
        cases = {f"server {HOST_CANARY} runs": True, f"listen on port {PORT_CANARY}/tcp": True, f"address {IP_CANARY} here": True,
                 "token " + TOKEN_CANARY: True, "open port 443 for https": False, "ssh on port 22": False, f"{PORT_CANARY} seconds elapsed": False}
        for text, expected in cases.items():
            hit = "private-identifier" in ps.scan_line(text, pats)
            self.assertEqual(hit, expected, text.replace(HOST_CANARY, "<h>").replace(PORT_CANARY, "<p>"))

    def test_tracked_scanner_files_contain_no_private_values(self):
        self.write("local/environment/host.yml", f"host: {HOST_CANARY}\nssh_port: {PORT_CANARY}\n")
        pats = self.patterns()
        for name in (".gitleaks.toml", ".privacy-policy.json", ".gitignore"):
            text = open(os.path.join(self.repo, name), encoding="utf-8").read()
            self.assertNotIn(HOST_CANARY, text)
            self.assertEqual([r for r in ps.scan_file(name, text.encode(), pats) if r.rule == "private-identifier"], [], name)

    def test_generic_rules_apply_when_there_are_no_private_values(self):
        ps.POLICY = ps.load_policy(self.repo)
        self.assertIn("ip-address", ps.scan_line(f"x {IP_CANARY}", []))
        self.assertIn("domain-name", ps.scan_line("see zebra-" + "demo" + ".dev for details", []))
        self.assertNotIn("domain-name", ps.scan_line("see https://github.com/example/project", []))
        terms = ps.POLICY.get("forbidden_terms", [])
        if terms:  # the provider-neutral repository forbids some terms; the private one may forbid none
            self.assertIn("forbidden-term", ps.scan_line("the " + terms[0] + " panel", []))

    def test_the_forbidden_terms_in_the_policy_file_itself_are_not_a_finding(self):
        text = open(os.path.join(self.repo, ".privacy-policy.json"), "rb").read()
        ps.POLICY = ps.load_policy(self.repo)
        self.assertEqual([f for f in ps.scan_file(".privacy-policy.json", text, []) if f.rule == "forbidden-term"], [])


@unittest.skipUnless(HAVE_TOOLS, "needs the installed tools")
class OutputDisclosureTests(Fixture):
    """Scanner output, failure messages and Gitleaks output cannot disclose the values they found."""

    def tearDown(self):
        self.unstage_all()
        shutil.rmtree(os.path.join(self.repo, "local"), ignore_errors=True)
        for n in ("a.md", "b.md"):
            if os.path.exists(os.path.join(self.repo, n)):
                os.remove(os.path.join(self.repo, n))

    def test_no_canary_appears_in_any_output_stream(self):
        self.write("local/environment/host.yml", f"host: {HOST_CANARY}\nssh_port: {PORT_CANARY}\n")
        self.write("a.md", f"host {HOST_CANARY} port {PORT_CANARY}/tcp at {IP_CANARY} token {TOKEN_CANARY}\n")
        self.git("add", "a.md")
        for args in (["--staged"], [], ["--staged", "--explain"]):
            p = self.sh("privacy-scan.sh", *args)
            self.assertEqual(p.returncode, 1, " ".join(args))
            out = p.stdout + p.stderr
            for canary in (HOST_CANARY, PORT_CANARY, IP_CANARY, TOKEN_CANARY):
                self.assertNotIn(canary, out, canary[:4])
            self.assertIn("a.md", out)  # the location is reported, the value is not

    def test_gitleaks_findings_are_redacted(self):
        self.write("b.md", f"token = \"{TOKEN_CANARY}\"\n")
        self.git("add", "b.md")
        p = self.sh("privacy-scan.sh", "--staged")
        self.assertEqual(p.returncode, 1)
        self.assertIn("gitleaks", p.stdout)
        self.assertNotIn(TOKEN_CANARY, p.stdout + p.stderr)


@unittest.skipUnless(HAVE_TOOLS, "needs the installed tools")
class FailClosedTests(Fixture):
    """Missing scanners, invalid configuration or failed checks stop the operation; they never pass silently."""

    def setUp(self):
        self.write("a.md", "clean\n")
        self.git("add", "a.md")

    def tearDown(self):
        self.unstage_all()
        for n in ("a.md",):
            if os.path.exists(os.path.join(self.repo, n)):
                os.remove(os.path.join(self.repo, n))

    def with_file(self, rel, text):
        path = os.path.join(self.repo, rel)
        saved = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        self.write(rel, text)
        self.addCleanup(lambda: self.write(rel, saved) if saved is not None else os.remove(path))

    def test_invalid_gitleaks_configuration_is_not_a_pass(self):
        self.with_file(".gitleaks.toml", "this is [[[ not valid toml\n")
        self.assertEqual(self.sh("privacy-scan.sh", "--staged").returncode, 2)
        os.chdir(self.repo)
        self.assertEqual(doctor.check_gitleaks_config()[0], doctor.FAIL)

    def test_invalid_policy_file_is_not_a_pass(self):
        self.with_file(".privacy-policy.json", "{ not json")
        p = self.sh("privacy-scan.sh", "--staged")
        self.assertEqual(p.returncode, 2)
        self.assertIn("fail closed", p.stderr)

    def test_unknown_policy_setting_is_not_a_pass(self):
        self.with_file(".privacy-policy.json", '{"forbidden_term": []}')
        self.assertEqual(self.sh("privacy-scan.sh", "--staged").returncode, 2)

    def test_missing_scanner_is_not_a_pass(self):
        exe_dir = os.path.join(self.repo, ".local", "tools", "gitleaks")
        hidden = exe_dir + "-hidden"
        rename_with_retry(exe_dir, hidden)  # on Windows a scanner that just ran can hold its folder for a moment
        try:
            self.assertEqual(self.sh("privacy-scan.sh", "--staged").returncode, 2)
            os.chdir(self.repo)
            self.assertEqual(doctor.check_gitleaks()[0], doctor.FAIL)
        finally:
            rename_with_retry(hidden, exe_dir)

    def test_missing_python_stops_the_hooks(self):
        empty = tempfile.mkdtemp()
        try:
            p = subprocess.run([shutil.which("sh"), os.path.join(self.repo, "scripts", "py.sh"), "-c", "print(1)"], capture_output=True, text=True, env={"PATH": empty})
            self.assertEqual(p.returncode, 2)
            self.assertIn("Python 3.8 or newer is required", p.stderr)
        finally:
            os.rmdir(empty)

    def test_doctor_fails_when_the_hooks_are_not_active(self):
        os.chdir(self.repo)
        self.git("config", "--unset", "core.hooksPath", check=False)
        self.assertEqual(doctor.check_hooks_path()[0], doctor.FAIL)
        self.git("config", "core.hooksPath", ".githooks")
        self.assertEqual(doctor.check_hooks_path()[0], doctor.PASS)
        self.assertEqual(doctor.check_hook_files()[0], doctor.PASS)


class PrivateRefTests(Fixture):
    """Editor checkpoint refs and other private refs cannot be published by configuration either."""

    def test_doctor_flags_mirror_and_wildcard_push_configuration(self):
        os.chdir(self.repo)
        self.git("remote", "add", "origin", "https://example.com/r.git", check=False)
        self.git("config", "push.default", "simple")
        self.assertEqual(doctor.check_private_refs()[0], doctor.PASS)
        self.git("config", "remote.origin.mirror", "true")
        self.assertEqual(doctor.check_private_refs()[0], doctor.FAIL)
        self.git("config", "--unset", "remote.origin.mirror")
        self.git("config", "--add", "remote.origin.push", "refs/*:refs/*")
        self.assertEqual(doctor.check_private_refs()[0], doctor.FAIL)
        self.git("config", "--unset-all", "remote.origin.push")
        self.git("config", "push.default", "matching")
        self.assertEqual(doctor.check_private_refs()[0], doctor.FAIL)


class AgentInstructionTests(Fixture):
    def test_local_agent_instructions_are_ignored_and_never_tracked(self):
        os.chdir(self.repo)
        self.assertEqual(doctor.check_agent_instructions()[0], doctor.WARN)
        self.write("CLAUDE.md", "local instructions\n")
        try:
            self.assertEqual(doctor.check_agent_instructions()[0], doctor.PASS)
            ignored = self.git("check-ignore", "-q", "CLAUDE.md", check=False)
            self.assertEqual(ignored.returncode, 0)
        finally:
            os.remove(os.path.join(self.repo, "CLAUDE.md"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
