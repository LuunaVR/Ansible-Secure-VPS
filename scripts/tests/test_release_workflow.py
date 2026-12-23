"""The two stages of the release workflow: the real shell steps that hand the archive over, run with made-up files, and what the job with write access may do."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SH = shutil.which("sh")


def workflow():
    with open(os.path.join(ROOT, ".github", "workflows", "release.yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def pins(name):
    """{package: (version, number of hashes)} of a requirements file."""
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        text = re.sub(r"(?m)^#.*\n", "", fh.read()).replace("\\\n", " ")
    found = {}
    for line in filter(None, map(str.strip, text.split("\n"))):
        requirement, *options = line.split()
        package, _, version = requirement.partition("==")
        found[package.lower()] = (version, sum(bool(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", o)) for o in options))
    return found


class WriteAccessTests(unittest.TestCase):
    def test_only_the_draft_job_may_write_and_it_runs_no_code_from_outside(self):
        flow = workflow()
        self.assertEqual(flow["permissions"], {"contents": "read"})
        writers = [name for name, job in flow["jobs"].items() if "write" in (job.get("permissions") or {}).values()]
        self.assertEqual(writers, ["draft-release"])
        steps = flow["jobs"]["draft-release"]["steps"]
        self.assertEqual([s["uses"].split("@")[0] for s in steps if "uses" in s], ["actions/download-artifact"])
        self.assertFalse([s["name"] for s in steps if re.search(r"\b(pip|curl|git|npm)\b", s.get("run", ""))])

    def test_the_build_installs_only_hashed_packages_at_the_tested_version(self):
        installs = [line for s in workflow()["jobs"]["build"]["steps"] for line in s.get("run", "").split("\n") if "pip\" install" in line]
        self.assertEqual(len(installs), 1)
        for option in ("--require-hashes", "--only-binary :all:", "-r requirements-release.txt"):
            self.assertIn(option, installs[0])
        release = pins("requirements-release.txt")
        for package, (version, hashes) in release.items():
            self.assertTrue(version and hashes, package)  # one package without a hash makes pip refuse the whole file
        self.assertEqual(release["ansible-core"][0], pins("requirements-ci.txt")["ansible-core"][0])


@unittest.skipUnless(SH and shutil.which("sha256sum"), "needs a POSIX shell with sha256sum")
class HandOverTests(unittest.TestCase):
    """The digest the build job records is the one the draft job accepts, and any other content is refused."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = tmp.name
        os.mkdir(os.path.join(self.temp, "release"))
        self.put("luunavr-secure_vps-1.0.0.tar.gz", "archive")
        self.put("notes.md", "notes")
        self.run_sh("sha256sum ./*.tar.gz > SHA256SUMS", cwd=os.path.join(self.temp, "release"))
        steps = workflow()["jobs"]
        self.pack = next(s["run"] for s in steps["build"]["steps"] if s.get("id") == "pack")
        self.check = next(s["run"] for s in steps["draft-release"]["steps"] if "EXPECTED" in s.get("env", {}))
        output = os.path.join(self.temp, "output")
        self.assertEqual(self.run_sh(self.pack, GITHUB_OUTPUT=output).returncode, 0)
        with open(output, encoding="utf-8") as fh:
            self.digest = re.fullmatch(r"digest=([0-9a-f]{64})\n", fh.read()).group(1)

    def put(self, name, text):
        with open(os.path.join(self.temp, "release", name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def run_sh(self, script, cwd=None, **env):
        return subprocess.run([SH, "-c", script], cwd=cwd or self.temp, env=dict(os.environ, RUNNER_TEMP=self.temp, **env), capture_output=True, text=True)

    def accepted(self, digest=None):
        return self.run_sh(self.check, EXPECTED=self.digest if digest is None else digest).returncode == 0

    def test_the_files_of_the_build_job_are_accepted(self):
        self.assertTrue(self.accepted())

    def test_a_missing_digest_is_refused(self):
        self.assertFalse(self.accepted(digest=""))

    def test_a_changed_archive_is_refused(self):
        self.put("luunavr-secure_vps-1.0.0.tar.gz", "other archive")
        self.run_sh("sha256sum ./*.tar.gz > SHA256SUMS", cwd=os.path.join(self.temp, "release"))  # even with matching checksums
        self.assertFalse(self.accepted())

    def test_changed_notes_and_an_added_file_are_refused(self):
        self.put("extra.txt", "x")
        self.assertFalse(self.accepted())
        os.remove(os.path.join(self.temp, "release", "extra.txt"))
        self.assertTrue(self.accepted())
        self.put("notes.md", "other notes")
        self.assertFalse(self.accepted())


if __name__ == "__main__":
    unittest.main()
