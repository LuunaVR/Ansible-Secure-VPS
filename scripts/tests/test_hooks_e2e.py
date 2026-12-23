"""End-to-end test of the git hooks in a throwaway repository with a throwaway signing key and a local bare remote."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GITLEAKS_DIR = os.path.join(ROOT, ".local", "tools", "gitleaks")
NOREPLY = "t@users.noreply.github.com"
IP_PUBLIC = "8.9." + "10.11"
HAVE_TOOLS = os.path.isdir(GITLEAKS_DIR) and shutil.which("gpg") is not None and shutil.which("sh") is not None


@unittest.skipUnless(HAVE_TOOLS, "needs .local/tools/gitleaks (scripts/install-tools.sh), gpg and sh")
class HookEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = cls.tmp.name
        cls.gnupg = os.path.join(base, "gnupg")
        os.makedirs(cls.gnupg)
        os.chmod(cls.gnupg, 0o700)
        home = cls.gnupg
        if shutil.which("cygpath"):  # the MSYS gpg of Git for Windows does not understand a Windows-style GNUPGHOME
            home = subprocess.run(["cygpath", "-u", cls.gnupg], capture_output=True, text=True, check=True).stdout.strip()
        cls.env = dict(os.environ, GNUPGHOME=home, MSYS2_ENV_CONV_EXCL="GNUPGHOME",  # MSYS would turn the POSIX path into a Windows path for native Python, and gpg cannot read that
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, PRIVACY_PRIVATE_PATTERNS_FILE=os.devnull)
        subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key", f"Test <{NOREPLY}>", "ed25519", "sign", "never"],
                       env=cls.env, capture_output=True, check=True)
        out = subprocess.run(["gpg", "--list-secret-keys", "--with-colons"], env=cls.env, capture_output=True, text=True, check=True).stdout
        cls.key = next(l.split(":")[9] for l in out.splitlines() if l.startswith("fpr:"))
        cls.repo = os.path.join(base, "work")
        cls.remote = os.path.join(base, "remote.git")
        subprocess.run(["git", "init", "-q", "--bare", cls.remote], env=cls.env, check=True)
        os.makedirs(cls.repo)
        for name in (".githooks", "scripts", ".gitleaks.toml", ".gitignore", ".privacy-policy.json"):
            src = os.path.join(ROOT, name)
            dst = os.path.join(cls.repo, name)
            if os.path.isdir(src):
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            else:
                shutil.copy(src, dst)
        os.makedirs(os.path.join(cls.repo, ".local", "tools"))
        shutil.copytree(GITLEAKS_DIR, os.path.join(cls.repo, ".local", "tools", "gitleaks"))
        for args in (["init", "-q", "-b", "main"], ["config", "user.name", "Test"], ["config", "user.email", NOREPLY],
                     ["config", "commit.gpgsign", "true"], ["config", "user.signingkey", cls.key], ["config", "core.hooksPath", ".githooks"],
                     ["remote", "add", "origin", cls.remote]):
            cls.git(*args)

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=cls.env, capture_output=True)
        cls.tmp.cleanup()

    @classmethod
    def git(cls, *args, env=None, check=True):
        proc = subprocess.run(["git", "-C", cls.repo] + list(args), env=dict(cls.env, **(env or {})), capture_output=True, text=True)
        if check and proc.returncode != 0:
            raise AssertionError(f"git {args} failed: {proc.stderr}")
        return proc

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def approve(self, ref, *extra):
        """The owner's separate push approval (scripts/approve-push.sh): a commit is never enough to push."""
        p = subprocess.run(["sh", "scripts/approve-push.sh", ref, *extra], cwd=self.repo, env=self.env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def commit(self, msg, utc=True):
        return self.git("commit", "-q", "-m", msg, env={"TZ": "UTC"} if utc else {"TZ": "M" + "ST7"}, check=False)

    # The tests run in order: each builds on the repository state of the previous one.
    def test_1_bad_message_is_rejected(self):
        self.write("a.md", "hello\n")
        self.git("add", "a.md")
        p = self.commit("Add the First File, now")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("commit message rejected", p.stderr)

    def test_2_non_utc_time_is_rejected(self):
        p = self.commit("docs: add first file", utc=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("time zone is not UTC", p.stderr)
        self.assertIn("scripts/commit.sh", p.stderr)  # the failure says how to fix it

    def test_3_a_staged_leak_is_rejected_and_the_output_is_redacted(self):
        self.write("leak.md", f"host {IP_PUBLIC}\n")
        self.git("add", "leak.md")
        p = self.commit("docs: add leak")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("leak.md:1: ip-address", p.stdout + p.stderr)
        self.assertNotIn(IP_PUBLIC, p.stdout + p.stderr)
        self.git("rm", "-q", "--cached", "leak.md")
        os.remove(os.path.join(self.repo, "leak.md"))

    def test_4_a_compliant_signed_utc_commit_passes(self):
        p = self.commit("docs: add first file")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("G", self.git("log", "-1", "--format=%G?").stdout)
        self.assertTrue(self.git("log", "-1", "--format=%ai %ci").stdout.strip().endswith("+0000"))

    def test_5_push_of_a_good_branch_passes_the_full_gate(self):
        p = self.git("push", "-q", "origin", "main", check=False)
        self.assertNotEqual(p.returncode, 0)  # a signed, compliant commit is still not a push approval
        self.assertIn("no approval record", p.stderr)
        self.approve("main")
        p = self.git("push", "-q", "origin", "main", check=False)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("pre-push checks passed", p.stdout + p.stderr)

    def push_tag(self, name, *args, zone="UTC"):
        self.git("tag", name, *args, env={"TZ": zone})
        self.approve(name)
        return self.git("push", "-q", "origin", name, check=False)

    def test_5b_a_tag_is_judged_before_it_leaves(self):
        p = self.push_tag("v0.1.0", "-a", "-m", "v0.1.0")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for name, args, zone, why in (("v0.1.1", ("-a", "-m", "v0.1.1"), "M" + "ST7", "tagger time zone is not UTC"),
                                      ("v0.1.2", ("-a", "-m", f"built at {IP_PUBLIC}"), "UTC", "the message breaks a privacy rule (ip-address)"),
                                      ("v0.1.3", (), "UTC", "a release tag (v*) must be annotated")):
            p = self.push_tag(name, *args, zone=zone)
            self.assertNotEqual(p.returncode, 0, why)
            self.assertIn(why, p.stderr)
            self.assertNotIn(IP_PUBLIC, p.stdout + p.stderr)
            self.git("tag", "-d", name)
        remote_tags = subprocess.run(["git", "-C", self.remote, "tag"], capture_output=True, text=True, env=self.env).stdout.split()
        self.assertEqual(remote_tags, ["v0.1.0"])

    def test_5c_an_address_in_a_commit_message_stops_the_push(self):
        self.write("a.md", "hello again\n")
        self.git("add", "a.md")
        p = self.commit(f"fix: allow {IP_PUBLIC}")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.approve("main")
        p = self.git("push", "-q", "origin", "main", check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("the message breaks a privacy rule (ip-address)", p.stderr)
        self.assertNotIn(IP_PUBLIC, p.stdout + p.stderr)
        self.git("reset", "-q", "--hard", "origin/main")

    def test_6_agent_refs_and_mirror_pushes_are_refused(self):
        head = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("update-ref", "refs/agents/checkpoint-1", head)
        p = self.git("push", "origin", "refs/agents/checkpoint-1:refs/agents/checkpoint-1", check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("never leave this machine", p.stderr)
        p = self.git("push", "--mirror", "origin", check=False)   # --mirror sends every ref, including refs/agents
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("never leave this machine", p.stderr)
        self.git("push", "--all", "origin", check=False)           # --all sends branches only, so the checkpoint ref stays behind
        remote_refs = subprocess.run(["git", "-C", self.remote, "for-each-ref"], capture_output=True, text=True, env=self.env).stdout
        self.assertNotIn("refs/agents", remote_refs)

    def test_7_an_unsigned_commit_cannot_be_pushed(self):
        self.write("b.md", "second\n")
        self.git("add", "b.md")
        p = self.git("-c", "commit.gpgsign=false", "commit", "-q", "-m", "docs: add second file", env={"TZ": "UTC"}, check=False)
        # the pre-commit hook already refuses the unsigned setup
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("commits must be signed", p.stderr)
        # a commit made around the hooks (as another tool might) is still caught before it leaves
        p = self.git("-c", "core.hooksPath=/nonexistent", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "docs: add second file", env={"TZ": "UTC"}, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.approve("main")
        p = self.git("push", "origin", "main", check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("not signed with a good signature", p.stderr)

    def test_8_a_secret_in_history_blocks_the_push_even_if_removed_later(self):
        self.git("reset", "-q", "--hard", "origin/main")
        self.write("c.md", f"host {IP_PUBLIC}\n")
        self.git("add", "c.md")
        # bypass only the pre-commit hook to simulate a commit made elsewhere, signed and UTC
        p = self.git("-c", "core.hooksPath=/nonexistent", "commit", "-q", "-m", "docs: add third file", env={"TZ": "UTC"}, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.git("rm", "-q", "c.md")
        p = self.git("-c", "core.hooksPath=/nonexistent", "commit", "-q", "-m", "docs: remove third file", env={"TZ": "UTC"}, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        # two commits are not one body of work: refused before any content check, even with an approval
        self.approve("main")
        p = self.git("push", "origin", "main", check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("brings 2 new commits", p.stderr)
        # with an explicit, reasoned exception the content scan is reached, and it still blocks the push
        self.approve("main", "--exception", "test: isolate the content scan")
        p = self.git("push", "origin", "main", check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("EXCEPTION for main", p.stderr)
        self.assertIn("c.md", p.stdout + p.stderr)
        self.assertNotIn(IP_PUBLIC, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
