import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import privacy_scan as ps  # noqa: E402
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
        head = self.commit("a.md", mail=OTHER_MAIL, date="2026-01-02T03:04:05+0545", committer_mail="noreply@github.com")
        problems = rp.check_commits(rp.ZERO, head, signatures=False, allow_github_web=True)
        self.assertEqual(len(problems), 2)  # author and committer
        self.assertTrue(all("time zone is not UTC" in p for p in problems))

    def test_a_github_merge_commit_author_date_is_judged_only_for_the_owner(self):
        owner = "1+maintainer@users.noreply.github.com"
        local, utc = "2026-01-02T03:04:05+0545", "2026-01-01T21:19:05+0000"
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
        self.assertFalse(any("+0545" in p for p in problems))  # the offset itself is never printed

    def test_compliant_commit_passes_without_signature_check(self):
        head = self.commit("a.md")
        self.assertEqual(rp.check_commits(rp.ZERO, head, signatures=False), [])

    def test_unsigned_commit_fails_when_signatures_are_required(self):
        head = self.commit("a.md")
        problems = rp.check_commits(rp.ZERO, head, signatures=True)
        self.assertEqual(len(problems), 1)
        self.assertIn("not signed", problems[0])

    def test_wrong_email_and_non_utc_time_are_reported_without_echoing_values(self):
        head = self.commit("a.md", mail=OTHER_MAIL, date="2026-01-02T03:04:05+0545")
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

    def test_the_names_and_the_message_of_every_new_commit_reach_the_scanner(self):
        self.commit("a.md")
        head = self.commit("b.md")
        seen = []
        self.assertEqual(rp.check_commits(rp.ZERO, head, signatures=False, scan=lambda text: seen.append(text.strip()) or []), [])
        self.assertEqual(seen, ["T", "T", "docs: add file"] * 2)  # author, committer and message as the real git prints them
        problems = rp.check_commits(rp.ZERO, head, signatures=False, scan=lambda text: ["some-rule"] if text == "T" else [])
        self.assertEqual(len(problems), 4)

    def test_commit_identity_check_flags_time_zone_and_unsigned_setup(self):
        git(self.repo, "config", "user.email", NOREPLY_MAIL)
        problems = rp.check_identity()
        joined = " ".join(problems)
        self.assertIn("commits must be signed", joined)
        self.assertIn("no signing key", joined)
        self.assertEqual(rp.ident_problems("author", NOREPLY_MAIL, "+0000"), [])
        self.assertTrue(rp.ident_problems("author", NOREPLY_MAIL, "+0545"))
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


IP_PUBLIC = "8.9." + "10.11"
HOST = "zebra-" + "node-9"
PERSON = "Jane " + "Realname"
SHA, TAG_SHA = "a" * 40, "b" * 40


def tag_text(name="Acme", mail=NOREPLY_MAIL, zone="+0000", tag="v1.0.0", message="v1.0.0", target=f"object {SHA}\ntype commit"):
    """A tag object the way `git cat-file tag` prints it."""
    return f"{target}\ntag {tag}\ntagger {name} <{mail}> 1767323045 {zone}\n\n{message}\n"


def commit_answers(author="Acme", committer="Acme", mail=NOREPLY_MAIL, committer_mail=NOREPLY_MAIL, message="docs: add file"):
    """The two `git log` answers of check_commits for one new commit."""
    utc = "2026-01-02 03:04:05 +0000"
    return {"log --no-merges": "\t".join((SHA, mail, committer_mail, utc, utc, "G")), "log -z": "\x1f".join((SHA, committer_mail, author, committer, message + "\n")) + "\0"}


class PublishedTextTests(unittest.TestCase):
    """Names, messages and tag objects are published like files. Git's answers are made up here, in git's own format: a tag or a commit with somebody
    else's identity is never created. test_hooks_e2e.py pushes real tags."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.write(".privacy-policy.json", json.dumps({"approved_public": ["Acme"], "allowed_domains": ["example.com"]}))
        self.write("patterns.txt", f"(?i)\\b{PERSON}\\b\n{HOST}\nAcme\n")
        for patch in (mock.patch.dict(os.environ, PRIVACY_PRIVATE_PATTERNS_FILE=os.path.join(self.root, "patterns.txt")), mock.patch.object(ps, "POLICY", ps.POLICY)):
            patch.start()
            self.addCleanup(patch.stop)

    def write(self, name, text):
        with open(os.path.join(self.root, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def run_policy(self, args, answers, stdin=""):
        """The exit code and the output of the real command line, with git's answers looked up by the start of the git command."""
        answers = dict(answers, **{"rev-parse --show-toplevel": self.root})

        def git(call, check=True):
            return next(text for start, text in answers.items() if " ".join(call).startswith(start))

        out = io.StringIO()
        with mock.patch.object(rp, "git", git), mock.patch.object(sys, "stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = rp.main(args)
        for value in (IP_PUBLIC, HOST, PERSON, OTHER_MAIL, "+0545"):
            self.assertNotIn(value, out.getvalue())  # a failure names the field, never its value
        return code, out.getvalue()

    def push(self, ref="refs/tags/v1.0.0", kind="tag", **tag):
        answers = {"cat-file -t": kind, f"cat-file tag {TAG_SHA}": tag_text(**tag), f"cat-file tag {SHA}": tag_text(message=f"on {HOST}")}
        return self.run_policy(["names"], answers, f"{ref} {TAG_SHA} {ref} {rp.ZERO}\n")

    def commits(self, *options, **commit):
        return self.run_policy(["commits", *options, rp.ZERO, SHA], commit_answers(**commit))

    def assertRefused(self, result, text):
        self.assertEqual(result[0], 1, result[1])
        self.assertIn(text, result[1])

    def test_a_clean_tag_passes_and_its_signature_is_not_read_as_text(self):
        signature = "-----BEGIN PGP SIGNATURE-----\nComment: made by tool." + "dev\n\nabc=\n-----END PGP SIGNATURE-----"
        self.assertEqual(self.push(message="v1.0.0\n" + signature)[0], 0)
        self.assertRefused(self.push(message="see tool." + "dev\n" + signature), "the message breaks a privacy rule (domain-name)")

    def test_a_tagger_follows_the_identity_rules_of_a_commit(self):
        self.assertRefused(self.push(zone="+0545"), "tagger time zone is not UTC")
        self.assertRefused(self.push(mail=OTHER_MAIL), "tagger e-mail is not a GitHub noreply address")

    def test_the_text_fields_of_a_tag_are_scanned(self):
        self.assertRefused(self.push(name=PERSON), "the tagger name breaks a privacy rule (private-identifier)")
        self.assertRefused(self.push(message=f"release\n\nbuilt at {IP_PUBLIC}"), "the message breaks a privacy rule (ip-address)")
        self.assertRefused(self.push(tag=HOST), "the tag name breaks a privacy rule")  # the name inside the object, which can differ from the pushed one
        self.assertRefused(self.push(target=f"object {SHA}\ntype tag"), "the message breaks a privacy rule")  # a tag of a tag publishes the inner one too

    def test_a_tag_without_a_readable_tagger_is_refused(self):
        code, out = self.run_policy(["names"], {"cat-file -t": "tag", "cat-file tag": f"object {SHA}\ntype commit\ntag v1\n\nv1"}, f"refs/tags/v1 {TAG_SHA} refs/tags/v1 {rp.ZERO}\n")
        self.assertRefused((code, out), "the tagger cannot be read")

    def test_branch_and_tag_names_are_scanned(self):
        self.assertRefused(self.push(ref=f"refs/heads/fix/{HOST}", kind="commit"), "ref 1 of this push: the branch name breaks a privacy rule")
        self.assertRefused(self.push(ref=f"refs/tags/{HOST}"), "ref 1 of this push: the tag name breaks a privacy rule")
        self.assertEqual(self.push(ref="refs/heads/fix/acme-page", kind="commit")[0], 0)

    def test_a_release_tag_must_be_annotated(self):
        self.assertRefused(self.push(kind="commit"), "must be annotated")
        self.assertEqual(self.push(ref="refs/tags/nightly", kind="commit")[0], 0)

    def test_deleting_a_ref_publishes_nothing(self):
        self.assertEqual(self.run_policy(["names"], {}, f"(delete) {rp.ZERO} refs/heads/{HOST} {SHA}\n")[0], 0)

    def test_the_names_and_the_message_of_a_commit_are_scanned(self):
        self.assertEqual(self.commits()[0], 0)  # an approved public name matches a private pattern and stays allowed
        self.assertRefused(self.commits(author=PERSON), "the author name breaks a privacy rule (private-identifier)")
        self.assertRefused(self.commits(committer=PERSON), "the committer name breaks a privacy rule (private-identifier)")
        self.assertRefused(self.commits(message=f"fix: allow {IP_PUBLIC}"), "the message breaks a privacy rule (ip-address)")

    def test_names_of_a_commit_github_made_for_a_pull_request_never_fail_ci(self):
        merged = dict(author="someone." + "dev", committer="GitHub", mail=OTHER_MAIL, committer_mail="noreply@github.com",
                      message=f"ci: bump tool (#1)\n\nCo-authored-by: Someone <{OTHER_MAIL}>")
        ci = ("--no-signatures", "--allow-github-web-commits", "--owner-login", "maintainer")
        self.assertEqual(self.commits(*ci, **merged)[0], 0)
        self.assertEqual(self.commits(*ci, **dict(merged, author="dependabot[bot]", mail="1+dependabot[bot]@users.noreply.github.com"))[0], 0)
        self.assertRefused(self.commits(**merged), "the author name breaks a privacy rule")  # before a push from this machine they are judged like any other

    def test_unusable_private_patterns_stop_the_check(self):
        self.write("patterns.txt", "(unclosed\n")
        self.assertEqual(self.push()[0], 2)


if __name__ == "__main__":
    unittest.main()
