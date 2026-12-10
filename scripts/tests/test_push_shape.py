"""The one-commit, one-push rule, tested with real `git push` calls into disposable local bare repositories (never a real remote), driven by a
minimal pre-push hook that runs only the shape check, so the tests need neither signing keys nor scanners."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HOOK = """#!/bin/sh
set -eu
input=$(cat)
printf '%s\\n' "$input" | sh scripts/py.sh scripts/push_shape.py check "${1:-}"
printf '%s\\n' "$input" | sh scripts/py.sh scripts/push_shape.py consume
"""
SH = shutil.which("sh")


@unittest.skipUnless(SH and shutil.which("git"), "needs git and a POSIX shell")
class PushShapeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        self.remote = os.path.join(base, "remote.git")
        self.work = os.path.join(base, "work")
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        subprocess.run(["git", "init", "-q", "--bare", self.remote], env=self.env, check=True)
        os.makedirs(os.path.join(self.work, "scripts"))
        for name in ("push_shape.py", "py.sh", "approve-push.sh"):
            shutil.copy(os.path.join(ROOT, "scripts", name), os.path.join(self.work, "scripts", name))
        self.git("init", "-q", "-b", "main")
        for args in (["config", "user.name", "T"], ["config", "user.email", "t@users.noreply.github.com"], ["config", "commit.gpgsign", "false"],
                     ["remote", "add", "origin", self.remote]):
            self.git(*args)
        hook = os.path.join(self.work, ".git", "hooks", "pre-push")
        with open(hook, "w", newline="\n") as fh:
            fh.write(HOOK)
        os.chmod(hook, 0o755)
        self.counter = 0

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args, check=True):
        p = subprocess.run(["git", "-C", self.work] + list(args), capture_output=True, text=True, env=self.env)
        if check and p.returncode != 0:
            raise AssertionError(f"git {args}: {p.stderr}")
        return p

    def commit(self, n=1):
        for _ in range(n):
            self.counter += 1
            with open(os.path.join(self.work, f"f{self.counter}.txt"), "w") as fh:
                fh.write(str(self.counter))
            self.git("add", "-A", "--", f"f{self.counter}.txt")
            self.git("commit", "-q", "-m", f"c{self.counter}")

    def approve(self, ref, *extra):
        return subprocess.run([SH, "scripts/approve-push.sh", ref, *extra], cwd=self.work, capture_output=True, text=True, env=self.env)

    def push(self, *refspecs, extra=()):
        return self.git("push", *extra, "origin", *refspecs, check=False)

    def assertRefused(self, p, text):
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn(text, p.stderr)

    def remote_refs(self):
        return subprocess.run(["git", "-C", self.remote, "for-each-ref", "--format=%(refname)"], capture_output=True, text=True, env=self.env).stdout.split()

    # --- the initial push
    def test_a_single_initial_commit_with_an_approval_goes_through(self):
        self.commit()
        self.assertRefused(self.push("main"), "no approval record")  # a commit approval is not a push approval
        self.assertEqual(self.approve("main").returncode, 0)
        p = self.push("main")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("refs/heads/main", self.remote_refs())

    def test_an_initial_push_of_two_commits_is_refused_even_with_an_approval(self):
        self.commit(2)
        self.approve("main")
        self.assertRefused(self.push("main"), "brings 2 new commits")
        self.assertEqual(self.remote_refs(), [])

    def test_an_exception_needs_a_reason_and_is_reported_loudly(self):
        self.commit(2)
        self.approve("main", "--exception", "history import approved by the owner")
        p = self.push("main")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("EXCEPTION for main", p.stderr)
        self.assertIn("history import approved by the owner", p.stderr)

    def test_an_approval_is_good_for_one_push_of_exactly_one_commit(self):
        self.commit()
        self.approve("main")
        self.assertEqual(self.push("main").returncode, 0)
        self.commit()
        self.assertRefused(self.push("main"), "no approval record")  # the first approval was used up
        self.commit()
        self.approve("main")  # approves the commit as it is now; the earlier unpushed commit makes this a two-commit push
        self.assertRefused(self.push("main"), "brings 2 new commits")

    def test_an_approval_for_a_different_commit_does_not_count(self):
        self.commit()
        self.approve("main")
        self.commit()  # the approved commit is no longer the tip
        p = self.push("main")
        self.assertNotEqual(p.returncode, 0)

    # --- later pushes
    def test_later_pushes_must_bring_exactly_one_commit(self):
        self.commit()
        self.approve("main")
        self.assertEqual(self.push("main").returncode, 0)
        self.commit(2)
        self.approve("main")
        self.assertRefused(self.push("main"), "brings 2 new commits")
        self.git("reset", "-q", "--hard", "HEAD~1")
        self.approve("main")
        self.assertEqual(self.push("main").returncode, 0)

    def test_force_pushes_and_rewritten_history_are_refused(self):
        self.commit(); self.approve("main"); self.push("main")
        self.git("commit", "-q", "--amend", "-m", "amended")
        self.approve("main")
        self.assertRefused(self.push("main", extra=("--force",)), "not a fast-forward")
        self.approve("main", "--exception", "owner approved amending the pushed commit")
        p = self.push("main", extra=("--force",))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("EXCEPTION", p.stderr)

    def test_merge_commits_are_refused(self):
        self.commit(); self.approve("main"); self.push("main")
        self.git("checkout", "-q", "-b", "topic")
        self.commit()
        self.git("checkout", "-q", "main")
        self.commit()
        self.git("merge", "-q", "--no-ff", "-m", "merge", "topic")
        self.approve("main")
        self.assertRefused(self.push("main"), "brings")

    # --- branches, tags, deletions and other refs
    def test_a_new_branch_brings_one_commit_or_none(self):
        self.commit(); self.approve("main"); self.push("main")
        self.git("branch", "alias")  # at the commit the remote already has
        self.approve("alias")
        self.assertEqual(self.push("alias").returncode, 0)
        self.git("checkout", "-q", "-b", "feature")
        self.commit(2)
        self.approve("feature")
        self.assertRefused(self.push("feature"), "brings 2 new commits")
        self.git("reset", "-q", "--hard", "HEAD~1")
        self.approve("feature")
        self.assertEqual(self.push("feature").returncode, 0)

    def test_two_branches_cannot_be_pushed_together(self):
        self.commit(); self.approve("main"); self.push("main")
        self.git("checkout", "-q", "-b", "a"); self.commit()
        self.git("checkout", "-q", "main"); self.git("checkout", "-q", "-b", "b"); self.commit()
        self.approve("a"); self.approve("b")
        self.assertRefused(self.push("a", "b"), "more than one branch")
        self.assertNotIn("refs/heads/a", self.remote_refs())
        self.assertNotIn("refs/heads/b", self.remote_refs())
        self.assertEqual(self.push("a").returncode, 0)  # a refused push does not use up the approvals, so one branch at a time works
        self.assertEqual(self.push("b").returncode, 0)

    def test_tags_need_approval_and_may_point_at_pushed_commits(self):
        self.commit(); self.approve("main"); self.push("main")
        self.git("tag", "v1")
        self.assertRefused(self.push("v1"), "no approval record")
        self.approve("v1")
        self.assertEqual(self.push("v1").returncode, 0)
        self.assertIn("refs/tags/v1", self.remote_refs())

    def test_a_tag_pushed_with_its_one_new_commit_is_one_body_of_work(self):
        self.commit(); self.approve("main"); self.push("main")
        self.commit()
        self.git("tag", "-a", "v2", "-m", "release")
        self.approve("main"); self.approve("v2")
        p = self.push("main", "v2")
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_deleting_a_remote_ref_needs_an_explicit_approval(self):
        self.commit(); self.approve("main"); self.push("main")
        self.git("branch", "old"); self.approve("old"); self.push("old")
        self.assertRefused(self.push(":old"), "deleting a remote ref needs the owner's approval")
        r = self.approve("--delete", "refs/heads/old")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.push(":old").returncode, 0)
        self.assertNotIn("refs/heads/old", self.remote_refs())

    def test_refs_other_than_branches_and_tags_are_refused(self):
        self.commit()
        head = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("update-ref", "refs/custom/x", head)
        self.approve("refs/custom/x")
        self.assertRefused(self.push("refs/custom/x:refs/custom/x"), "only branches and tags")

    # --- fail closed and CI
    def test_a_remote_tip_this_clone_does_not_have_fails_closed(self):
        self.commit(); self.approve("main"); self.push("main")
        other = os.path.join(self.tmp.name, "other")
        subprocess.run(["git", "clone", "-q", "-b", "main", self.remote, other], env=self.env, check=True)
        for args in (["config", "user.name", "T"], ["config", "user.email", "t@users.noreply.github.com"], ["config", "commit.gpgsign", "false"]):
            subprocess.run(["git", "-C", other] + args, env=self.env, check=True)
        open(os.path.join(other, "z.txt"), "w").write("z")
        subprocess.run(["git", "-C", other, "add", "z.txt"], env=self.env, check=True)
        subprocess.run(["git", "-C", other, "commit", "-q", "-m", "z"], env=self.env, check=True)
        subprocess.run(["git", "-C", other, "push", "-q", "origin", "main"], env=self.env, check=True)  # the other clone has no hook
        self.commit(); self.approve("main")
        p = self.push("main")
        self.assertNotEqual(p.returncode, 0)  # git itself rejects it, or the check refuses: never a pass

    def test_ci_range_check_counts_commits_and_merges(self):
        self.commit()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.commit()
        head = self.git("rev-parse", "HEAD").stdout.strip()
        run = lambda *a: subprocess.run([SH, "scripts/py.sh", "scripts/push_shape.py", "range", *a], cwd=self.work, capture_output=True, text=True, env=self.env)
        self.assertEqual(run(base, head).returncode, 0)
        self.assertEqual(run("0" * 40, base).returncode, 0)  # the initial push: one commit
        self.assertEqual(run("0" * 40, head).returncode, 1)  # the initial push: two commits
        self.commit()
        self.assertEqual(run(base, self.git("rev-parse", "HEAD").stdout.strip()).returncode, 1)


if __name__ == "__main__":
    unittest.main()
