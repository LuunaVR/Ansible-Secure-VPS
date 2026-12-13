import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import repo_policy as rp  # noqa: E402

CHECK = os.path.join(HERE, "..", "commit-message-check.sh")
NOREPLY_MAIL = "t@users.noreply.github.com"
OTHER_MAIL = "someone" + "@" + "corp.test"


def message_ok(text):
    proc = subprocess.run(["sh", CHECK], input=text.encode(), capture_output=True)
    return proc.returncode == 0, proc.stderr.decode()


class CommitMessageRuleTests(unittest.TestCase):
    def test_accepted_messages(self):
        for msg in ("docs: add backup runbook", "feat: add netdata role", "fix: keep probe window wide", "ci: add privacy workflow",
                    "chore: tidy", "revert: undo last change\n", "docs: one two three four five six"):
            ok, err = message_ok(msg)
            self.assertTrue(ok, msg + " -> " + err)

    def test_rejected_messages(self):
        bad = {
            "": "empty",
            "Docs: add runbook": "capital",
            "docs: add Runbook": "capital",
            "docs add runbook": "no colon",
            "update: add runbook": "unknown type",
            "docs: add, remove runbook": "comma",
            "docs: one two three four five six seven": "eight words",
            "docs: add runbook\n\nlonger body": "body",
            "docs: add runbook\n\nCo-Authored-By: someone": "trailer",
            "docs:add runbook": "missing space",
        }
        for msg, why in bad.items():
            ok, err = message_ok(msg)
            self.assertFalse(ok, why)
            self.assertIn("commit message rejected", err, why)
            self.assertIn("types:", err, why)  # the failure says how to fix it

    def test_merge_commits_are_not_checked(self):
        self.assertTrue(message_ok("Merge branch 'x'")[0])


def git(repo, *args, env=None, check=True):
    e = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, **(env or {}))
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, env=e, check=check).stdout


class CommitPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.name", "Test")
        git(self.repo, "config", "commit.gpgsign", "false")
        self.cwd = os.getcwd()
        os.chdir(self.repo)
        # isolate from the real global and system git configuration (it holds a signing key)
        self.saved = {k: os.environ.get(k) for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM")}
        os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
        os.environ["GIT_CONFIG_SYSTEM"] = os.devnull

    def tearDown(self):
        os.chdir(self.cwd)
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def commit(self, name, mail=NOREPLY_MAIL, date="2026-01-02T03:04:05+0000", committer_mail=None, committer_date=None):
        with open(os.path.join(self.repo, name), "w") as fh:
            fh.write(name)
        git(self.repo, "add", name)
        env = {"GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": mail, "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": committer_mail or mail,
               "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": committer_date or date}
        git(self.repo, "commit", "-q", "-m", "docs: add file", env=env)
        return git(self.repo, "rev-parse", "HEAD").strip()

    def test_a_github_merge_commit_identity_is_not_judged_in_the_ci_report_only(self):
        head = self.commit("a.md", mail=OTHER_MAIL, committer_mail="noreply@github.com")
        self.assertTrue(rp.check_commits(rp.ZERO, head, signatures=False))  # the local hooks (and the default) still judge it
        self.assertEqual(rp.check_commits(rp.ZERO, head, signatures=False, allow_github_web=True), [])
        # the allowance is only for GitHub's own committer: a contributor's own commit pushed straight to main is still reported
        other = self.commit("b.md", mail=OTHER_MAIL, committer_mail=OTHER_MAIL)
        self.assertTrue(rp.check_commits(head, other, signatures=False, allow_github_web=True))

    def test_a_github_merge_commit_with_a_local_time_zone_is_reported_in_the_ci_report(self):
        head = self.commit("a.md", mail=OTHER_MAIL, date="2026-01-02T03:04:05-0700", committer_mail="noreply@github.com")
        problems = rp.check_commits(rp.ZERO, head, signatures=False, allow_github_web=True)
        self.assertEqual(len(problems), 2)  # author and committer
        self.assertTrue(all("time zone is not UTC" in p for p in problems))

    def test_a_github_merge_commit_author_date_is_judged_only_for_the_owner(self):
        owner = "1+maintainer@users.noreply.github.com"
        local, utc = "2026-01-02T03:04:05-0700", "2026-01-02T10:04:05+0000"
        web = "noreply@github.com"
        c1 = self.commit("c1.md", mail=OTHER_MAIL, date=local, committer_mail=web, committer_date=utc)
        self.assertEqual(rp.check_commits(rp.ZERO, c1, signatures=False, allow_github_web=True, owner_login="maintainer"), [])
        c2 = self.commit("c2.md", mail=OTHER_MAIL, date=utc, committer_mail=web, committer_date=local)
        self.assertEqual(len(rp.check_commits(c1, c2, signatures=False, allow_github_web=True, owner_login="maintainer")), 1)
        c3 = self.commit("c3.md", mail=owner, date=local, committer_mail=web, committer_date=utc)
        problems = rp.check_commits(c2, c3, signatures=False, allow_github_web=True, owner_login="Maintainer")
        self.assertEqual(len(problems), 1)
        self.assertIn("author time zone is not UTC", problems[0])
        c4 = self.commit("c4.md", mail="2+notmaintainer@users.noreply.github.com", date=local, committer_mail=web, committer_date=utc)
        self.assertEqual(rp.check_commits(c3, c4, signatures=False, allow_github_web=True, owner_login="maintainer"), [])
        self.assertFalse(any("-0700" in p for p in problems))  # the offset itself is never printed

    def test_compliant_commit_passes_without_signature_check(self):
        head = self.commit("a.md")
        self.assertEqual(rp.check_commits(rp.ZERO, head, signatures=False), [])

    def test_unsigned_commit_fails_when_signatures_are_required(self):
        head = self.commit("a.md")
        problems = rp.check_commits(rp.ZERO, head, signatures=True)
        self.assertEqual(len(problems), 1)
        self.assertIn("not signed", problems[0])

    def test_wrong_email_and_non_utc_time_are_reported_without_echoing_values(self):
        head = self.commit("a.md", mail=OTHER_MAIL, date="2026-01-02T03:04:05-0700")
        problems = rp.check_commits(rp.ZERO, head, signatures=False)
        text = " ".join(problems)
        self.assertIn("e-mail is not a GitHub noreply address", text)
        self.assertIn("time zone is not UTC", text)
        self.assertNotIn(OTHER_MAIL, text)

    def test_range_checks_every_new_commit(self):
        first = self.commit("a.md")
        self.commit("b.md", mail=OTHER_MAIL)
        head = git(self.repo, "rev-parse", "HEAD").strip()
        self.assertEqual(rp.check_commits(first, head, signatures=False)[0].split(":")[0].startswith("commit"), True)
        self.assertEqual(len(rp.check_commits(rp.ZERO, head, signatures=False)), 2)  # a new branch: all of its commits, not just the tip

    def test_commit_identity_check_flags_time_zone_and_unsigned_setup(self):
        git(self.repo, "config", "user.email", NOREPLY_MAIL)
        problems = rp.check_identity()
        joined = " ".join(problems)
        self.assertIn("commits must be signed", joined)
        self.assertIn("no signing key", joined)
        self.assertEqual(rp.ident_problems("author", NOREPLY_MAIL, "+0000"), [])
        self.assertTrue(rp.ident_problems("author", NOREPLY_MAIL, "-0700"))
        self.assertTrue(rp.ident_problems("committer", OTHER_MAIL, "+0000"))


class RefPolicyTests(unittest.TestCase):
    def lines(self, *refs):
        return [f"{local} {'1' * 40} {remote} {'0' * 40}" for local, remote in refs]

    def test_agent_checkpoint_refs_are_refused(self):
        problems = rp.check_refs(self.lines(("refs/agents/session-1", "refs/agents/session-1")))
        self.assertEqual(len(problems), 1)
        self.assertIn("never leave this machine", problems[0])

    def test_pushing_a_local_branch_to_an_agent_ref_name_is_refused(self):
        self.assertEqual(len(rp.check_refs(self.lines(("refs/heads/main", "refs/agents/x")))), 1)

    def test_branches_and_tags_are_fine(self):
        self.assertEqual(rp.check_refs(self.lines(("refs/heads/main", "refs/heads/main"), ("refs/tags/v1", "refs/tags/v1"))), [])

    def test_deleting_a_remote_ref_is_not_a_push_of_content(self):
        line = f"(delete) {'0' * 40} refs/heads/old {'1' * 40}"
        self.assertEqual(rp.check_refs([line]), [])

    def test_mirror_style_push_listing_everything_is_refused(self):
        problems = rp.check_refs(self.lines(("refs/heads/main", "refs/heads/main"), ("refs/agents/a", "refs/agents/a"), ("refs/agents/b", "refs/agents/b")))
        self.assertEqual(len(problems), 2)


if __name__ == "__main__":
    unittest.main()
