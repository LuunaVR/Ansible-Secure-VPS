"""The release the setup page installs (docs/assets/javascripts/setup-release.js) must contain everything the page uses: the page is published from the
main branch, but a reader's server gets the pinned commit. Needs the commits and tags of the repository (in CI: fetch-depth 0). A commit that is not
there is a failure, not a skip, because the check would otherwise pass for nothing."""
import json
import os
import re
import subprocess
import unittest

from test_setup_page import JS, RELEASE, ROOT, SETTING, read

BAD_TAG = "v0.1.1"  # a release without the tunnel playbook, which the page runs


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True, encoding="utf-8", timeout=60)


def show(*args):
    done = git(*args)
    if done.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed, so the pinned release cannot be checked (fetch the full history and the tags): {done.stderr.strip()}")
    return done.stdout


def tool_name(path):
    """The name a role's file has on the server: a template loses its .j2."""
    name = path.rsplit("/", 1)[-1]
    return name[:-3] if name.endswith(".j2") else name


def role_files(paths):
    return {tool_name(path) for path in paths if re.match(r"roles/[^/]+/(files|templates)/", path)}


def used_by_the_page():
    """What the page's script names: the playbooks it runs, the settings it writes and the role files (commands and scripts) it calls."""
    script = read(JS)
    here = [os.path.relpath(os.path.join(folder, name), ROOT).replace(os.sep, "/")
            for folder, _, names in os.walk(os.path.join(ROOT, "roles")) for name in names]
    return {
        "playbook": set(re.findall(r'PLAYBOOK \+ "(\w+)', script)),
        "setting": set(SETTING.findall(script)),
        "tool": {name for name in role_files(here) if re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w-])", script)},
    }


def missing_in(commit):
    paths = show("ls-tree", "-r", "--name-only", commit).splitlines()
    there = {
        "playbook": {path[len("playbooks/"):-len(".yml")] for path in paths if re.fullmatch(r"playbooks/\w+\.yml", path)},
        "setting": set(json.loads(show("show", f"{commit}:schema/secure_vps.schema.json"))["properties"]),
        "tool": role_files(paths),
    }
    return sorted(f"{kind} {name}" for kind, names in used_by_the_page().items() for name in names - there[kind])


class PinnedReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        release = read(RELEASE)
        cls.tag = re.search(r'tag:\s*"([^"]*)"', release).group(1)
        cls.commit = re.search(r'commit:\s*"([^"]*)"', release).group(1)

    def test_what_the_page_uses_is_found(self):
        # Known names of each kind, so that a change in how the page is written cannot turn the checks below into checks of nothing.
        used = used_by_the_page()
        self.assertLessEqual({"tunnel", "baseline", "monitoring", "verify"}, used["playbook"])
        self.assertLessEqual({"accounts_admin_pubkey", "secure_vps_tunnel_subnet", "monitoring_agent_components"}, used["setting"])
        self.assertLessEqual({"secure-vps-access", "vpsmon-notify", "verify-baseline.sh"}, used["tool"])

    def test_the_pinned_release_has_everything_the_page_uses(self):
        self.assertEqual(missing_in(self.commit), [], f"the setup page uses these, and the release it installs ({self.tag}) does not have them")

    def test_the_pinned_commit_is_the_commit_of_the_pinned_tag(self):
        self.assertEqual(show("rev-parse", "--verify", self.tag + "^{commit}").strip(), self.commit)

    def test_a_release_without_a_playbook_the_page_runs_is_detected(self):
        if git("rev-parse", "--verify", "--quiet", BAD_TAG + "^{commit}").returncode != 0:
            self.skipTest(f"the tag {BAD_TAG} is not in this checkout")
        self.assertIn("playbook tunnel", missing_in(BAD_TAG))

    def test_a_commit_that_is_not_there_is_a_failure(self):
        with self.assertRaisesRegex(AssertionError, "cannot be checked"):
            missing_in("0" * 40)


if __name__ == "__main__":
    unittest.main()
