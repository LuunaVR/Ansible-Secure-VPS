import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import windows_acl as wa  # noqa: E402

ME = "S-1-5-21-1111111111-2222222222-3333333333-1001"
OTHER = "S-1-5-21-1111111111-2222222222-3333333333-1002"
ORPHAN = "S-1-5-21-9999999999-8888888888-7777777777-1001"


def sddl(*aces):
    return "D:PAI" + "".join(f"(A;OICI;FA;;;{t})" for t in aces)


def resolver(sid):
    return False if sid == ORPHAN else True


class SddlTests(unittest.TestCase):
    def test_entries_are_read_as_pairs_of_path_and_descriptor(self):
        text = "\n".join(["a", sddl("SY", "BA", ME), "a\\b.txt", sddl("SY", "WD")])
        entries = wa.parse_sddl_entries(text)
        self.assertEqual([e[0] for e in entries], ["a", "a\\b.txt"])
        self.assertEqual(entries[1][1], [("A", "SY"), ("A", "WD")])

    def test_owner_system_and_administrators_are_allowed(self):
        self.assertEqual(wa.classify([("A", "SY"), ("A", "BA"), ("A", "CO"), ("A", ME)], ME, resolver), ([], []))

    def test_broad_principals_and_other_accounts_are_problems(self):
        problems, warnings = wa.classify([("A", "WD"), ("A", "BU"), ("A", "AU"), ("A", OTHER)], ME, resolver)
        self.assertEqual(problems, ["Authenticated Users", "Everyone", "Users", "another account"])
        self.assertEqual(warnings, [])
        self.assertEqual(wa.classify([("A", "S-1-1-0")], ME, resolver)[0], ["Everyone"])  # the SID form is recognised like the abbreviation

    def test_profile_defaults_are_warnings_not_problems(self):
        problems, warnings = wa.classify([("A", "AC"), ("A", "S-1-15-2-2"), ("A", ORPHAN)], ME, resolver)
        self.assertEqual(problems, [])
        self.assertEqual(len(warnings), 2)

    def test_an_unknown_resolution_is_treated_as_another_account(self):
        self.assertEqual(wa.classify([("A", OTHER)], ME, lambda sid: None)[0], ["another account"])  # fail closed

    def test_deny_entries_are_not_reported(self):
        self.assertEqual(wa.classify([("D", "WD")], ME, resolver), ([], []))


@unittest.skipUnless(os.name == "nt", "native ACLs exist on Windows only")
class WindowsIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = os.path.join(self.tmp.name, "local")
        os.makedirs(self.folder)
        with open(os.path.join(self.folder, "secret.txt"), "w") as fh:
            fh.write("x")

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_private_folder_has_no_problems(self):
        problems, _warnings, error = wa.broad_access(self.folder)
        self.assertIsNone(error)
        self.assertEqual(problems, [])

    def test_a_folder_shared_with_everyone_is_detected_and_no_name_is_printed(self):
        subprocess.run(["icacls", self.folder, "/grant", "*S-1-1-0:(OI)(CI)R"], capture_output=True, check=True)  # only this throwaway folder is changed
        problems, _warnings, error = wa.broad_access(self.folder)
        self.assertIsNone(error)
        self.assertTrue(any("Everyone" in p for p in problems))
        self.assertTrue(any("secret.txt" in p for p in problems))  # the inherited entry reaches the file
        for p in problems:
            self.assertNotIn(os.environ.get("USERNAME", "\0"), p)

    def test_a_missing_inspector_is_an_error_not_a_pass(self):
        saved = wa.shutil.which
        wa.shutil.which = lambda name: None
        try:
            problems, _warnings, error = wa.broad_access(self.folder)
        finally:
            wa.shutil.which = saved
        self.assertTrue(error)


if __name__ == "__main__":
    unittest.main()
