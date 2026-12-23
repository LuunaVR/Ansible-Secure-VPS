"""The site's page scripts, run in node on a small stand-in for the browser (page_harness.js): saving your steps on the setup page, and the random
example addresses on the guide pages."""
import json
import os
import re
import shutil
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
SCRIPTS = os.path.join(ROOT, "docs", "assets", "javascripts")
HARNESS = os.path.join(HERE, "page_harness.js")
NODE = shutil.which("node")

SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOnlyAFakeKeyForThePageTestsAAAAAAAAAAAAAAAAAAAA admin@test"
WG_PUBLIC = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFAKEPUB0="


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def scenario(name, *args):
    run = subprocess.run([NODE, HARNESS, name, *args], capture_output=True, text=True, timeout=60)
    if run.returncode != 0:
        raise AssertionError(run.stderr)
    return json.loads(run.stdout)


def in_range(prefix):
    m = re.fullmatch(r"10\.(\d+)\.(\d+)\.", prefix)
    return bool(m) and 64 <= int(m.group(1)) <= 250 and 1 <= int(m.group(2)) <= 254


@unittest.skipUnless(NODE, "node is needed to run the page scripts")
class SaveYourStepsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.done = scenario("finished")
        cls.partial = scenario("partial")

    def test_the_whole_walk_reaches_done_with_every_addon(self):
        self.assertEqual(self.done["steps"][0], "WireGuard")
        self.assertEqual(self.done["steps"][-1], "Done")
        for step in ("Tunnel", "Discord Alerts", "Heartbeat", "Encrypted DNS", "Dev Account", "Provider Firewall"):
            self.assertIn(step, self.done["steps"])

    def test_the_secret_links_never_go_into_a_saved_file(self):
        # The four webhook links and the ping link were typed in, and are valid: neither file may hold any part of them.
        for kind in ("md", "pdf"):
            self.assertNotIn("SECRET-", self.done[kind], f"a secret link is in the {kind} file")
            self.assertNotIn("webhooks/1234", self.done[kind], kind)
        for name in ("Uptime", "System", "Security", "Digest"):
            self.assertIn(f"VPS_{name.upper()}=<paste your {name} link here>", self.done["md"])
        self.assertIn("<paste your ping link here>", self.done["md"])

    def test_public_keys_are_saved_in_full(self):
        for kind in ("md", "pdf"):
            self.assertIn(WG_PUBLIC, self.done[kind])
        self.assertIn(SSH_KEY, self.done["md"])
        self.assertNotIn("...", self.done["md"].split("## 3.")[0], "a key was shortened")

    def test_the_markdown_lists_every_step_in_order_with_its_commands(self):
        md = self.done["md"]
        headings = re.findall(r"^## \d+\. (.+)$", md, re.M)
        self.assertEqual(headings, self.done["steps"])
        self.assertNotIn("(to do)", md)
        self.assertIn("luunavr.secure_vps.verify -e @host_vars.yml", md)
        self.assertIn("```\nsudo reboot\n```", md)
        self.assertNotIn("Something went wrong", md, "help panels stay on the page")
        self.assertEqual(md.count("Not your IP."), 1, "the note is written once, at the top")

    def test_the_saved_steps_tell_how_to_undo(self):
        # The file may be all the reader has at hand when the new way in does not work.
        for kind in ("md", "pdf"):
            self.assertIn("secure-vps-access rollback", self.done[kind], kind)
        confirm = self.done["md"].split(". Confirm\n")[1].split("\n## ")[0]
        self.assertIn("```\nsecure-vps-access rollback\n```", confirm)

    def test_nothing_follows_sudo_i_in_the_same_block(self):
        # The new root shell swallows or skips the lines pasted after it.
        self.assertEqual(self.done["md"].count("```\nsudo -i\n```"), 3, "Install, Verify and Reboot")
        self.assertNotRegex(self.done["md"], r"sudo -i\n(?!```)")

    def test_only_the_pdf_says_that_its_long_commands_are_cut(self):
        words = "".join(re.findall(r"\((.*?)\) Tj", self.done["pdf"]))  # the file draws one word at a time
        self.assertIn("Long commands are cut into lines here.", words)
        self.assertNotIn("Long commands are cut", self.done["md"])

    def test_a_finished_setup_saves_at_once_with_the_right_types(self):
        self.assertTrue(self.done["menuOpen"])
        self.assertFalse(self.done["partialShown"])
        self.assertEqual(self.done["saves"], 2)
        self.assertEqual((self.done["mdType"], self.done["pdfType"]), ("text/markdown", "application/pdf"))

    def test_an_unfinished_setup_says_so_and_marks_the_later_steps(self):
        p = self.partial
        self.assertTrue(p["shown"])
        self.assertTrue(p["notice"].startswith("You haven't finished yet, so later steps will have placeholders."))
        self.assertEqual(p["savedBefore"], 0, "nothing is saved before Save")
        self.assertEqual(p["saves"], 1, "Cancel saves nothing")
        self.assertTrue(p["hiddenAfter"])
        headings = re.findall(r"^## (.+)$", p["md"], re.M)
        self.assertEqual(headings[:2], ["1. WireGuard", "2. Your Keys"])
        self.assertTrue(all(h.endswith(" (to do)") for h in headings[2:]), headings)

    def test_saving_does_not_change_the_page(self):
        self.assertEqual(scenario("pageUnchanged"), {"before": "Your Keys", "after": "Optional Addons"})

    def test_the_pdf_is_well_formed_and_carries_no_date_or_author(self):
        pdf = self.done["pdf"]
        self.assertTrue(pdf.startswith("%PDF-1.4\n"))
        self.assertTrue(pdf.endswith("%%EOF\n"))
        start = int(re.search(r"startxref\n(\d+)\n%%EOF\n$", pdf).group(1))
        self.assertTrue(pdf[start:].startswith("xref\n"))
        table = re.search(r"xref\n0 (\d+)\n0000000000 65535 f \n((?:\d{10} 00000 n \n)+)", pdf[start:])
        offsets = [int(x) for x in re.findall(r"(\d{10}) 00000 n", table.group(2))]
        self.assertEqual(len(offsets) + 1, int(table.group(1)))
        for number, offset in enumerate(offsets, 1):
            self.assertTrue(pdf[offset:].startswith(f"{number} 0 obj\n"), number)
        for length, body in re.findall(r"<< /Length (\d+) >>\nstream\n(.*?)\nendstream", pdf, re.S):
            self.assertEqual(int(length), len(body))
        self.assertGreaterEqual(pdf.count("/Type /Page "), 2, "a full setup takes more than one page")
        self.assertIn("/S /URI", pdf)
        for field in ("/CreationDate", "/ModDate", "/Author", "/Producer", "/Creator"):
            self.assertNotIn(field, pdf)
        self.assertEqual(re.findall(r"[^\x09\x0a\x0d\x20-\x7e]", pdf), [], "the file is plain ASCII, other characters are escaped")

    def test_the_font_width_tables_cover_the_printable_characters(self):
        script = read(os.path.join(SCRIPTS, "setup.js"))
        for name in ("HELV", "BOLD"):
            table = re.search(r"var " + name + r" = \[([^\]]*)\];", script)
            self.assertTrue(table, name)
            self.assertEqual(len(re.findall(r"\d+", table.group(1))), 95, f"{name} needs one width for each character from space to tilde")


@unittest.skipUnless(NODE, "node is needed to run the page scripts")
class KeyBoxTests(unittest.TestCase):
    """The two SSH key boxes: which lines they take, and what goes into the variables file."""

    BODY = "AAAAC3NzaC1lZDI1NTE5AAAAIOnlyAFakeKeyForThePageTestsAAAAAAAAAAAAAAAAAAAA"
    KEY = "ssh-ed25519 " + BODY
    TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp521", "sk-ssh-ed25519" + "@" + "openssh.com", "sk-ecdsa-sha2-nistp256" + "@" + "openssh.com")

    def boxes(self, *keys):
        return scenario("keys", json.dumps(keys))

    def role_pattern(self):
        text = read(os.path.join(ROOT, "roles", "accounts", "vars", "main.yml"))
        return re.compile(re.search(r"^accounts__pubkey_pattern: '(.+)'$", text, re.M).group(1))

    def written(self, seen):
        """The two values as YAML reads them: nothing in a double-quoted value may need unescaping."""
        self.assertIsNone(seen["stopped"], seen)
        self.assertEqual(seen["messages"], ["Valid key", "Valid key"], seen["key"])
        values = [re.fullmatch(r'accounts_(?:admin|agent)_pubkey: "([^"\\]*)"', line).group(1) for line in seen["lines"]]
        self.assertEqual(len(values), 2, seen)
        self.assertEqual(values[1], values[0].replace("OnlyAFake", "OtherFake"), "the two boxes follow the same rule")
        self.assertTrue(self.role_pattern().match(values[0]), f"the accounts role refuses {values[0]!r}")
        return values[0]

    def test_every_key_type_the_role_takes_is_accepted(self):
        for kind, seen in zip(self.TYPES, self.boxes(*(f"{kind} {self.BODY}" for kind in self.TYPES))):
            self.assertEqual(self.written(seen), f"{kind} {self.BODY}")

    def test_a_plain_comment_is_kept_and_any_other_is_left_out(self):
        plain = ("admin@laptop", "my_key-2.home")
        # A domain account on Windows, a name with a space, and characters that mean something to YAML, to a shell or to Ansible.
        other = ("corp\\sam@LAPTOP-1", "admin laptop", 'a"b', "a: b # c", "$(id) `id`", "{{ x }}", "zo\u00eb@laptop")
        for comment, seen in zip(plain, self.boxes(*(f"{self.KEY} {c}" for c in plain))):
            self.assertEqual(self.written(seen), f"{self.KEY} {comment}")
        for seen in self.boxes(*(f"{self.KEY} {c}" for c in other)):
            self.assertEqual(self.written(seen), self.KEY, seen["key"])

    def test_the_line_ending_of_a_pasted_key_is_dropped(self):
        for seen in self.boxes(self.KEY + " a@b\r\n", self.KEY + "\n"):
            self.assertIn(self.written(seen), (self.KEY + " a@b", self.KEY))

    def test_what_is_not_one_public_key_stops_the_page(self):
        private = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        for seen in self.boxes("ssh-ed25519", "ssh-ed25519 AAAA", "ssh-dss " + self.BODY, "ssh-ed25519 not base64!", f'from="10.0.0.2" {self.KEY}', "ssh-ed25519 " + self.KEY, private):
            self.assertEqual(seen["stopped"], "Your Keys", seen["key"])
            self.assertEqual(seen["messages"], ["That is a private key. Paste the .pub line." if seen["key"] == private else "Not a public key"])


@unittest.skipUnless(NODE, "node is needed to run the page scripts")
class LeavingAndDevKeyTests(unittest.TestCase):
    def test_the_browser_asks_only_when_answers_would_be_lost(self):
        self.assertEqual(scenario("leaving"), {"untouched": False, "onlyClicked": False, "typed": True, "end": "Done", "done": False})

    def test_the_dev_key_gets_its_own_file_and_must_be_another_key(self):
        seen = scenario("devKey")
        self.assertEqual(seen["own"]["Windows"], ["ssh-keygen -t ed25519", "Get-Content $env:USERPROFILE\\.ssh\\id_ed25519.pub"])
        self.assertEqual(seen["second"]["Windows"], ["ssh-keygen -t ed25519 -f $env:USERPROFILE\\.ssh\\dev_ed25519", "Get-Content $env:USERPROFILE\\.ssh\\dev_ed25519.pub"])
        for system in ("macOS", "Linux"):
            self.assertEqual(seen["own"][system], ["ssh-keygen -t ed25519", "cat ~/.ssh/id_ed25519.pub"])
            self.assertEqual(seen["second"][system], ["ssh-keygen -t ed25519 -f ~/.ssh/dev_ed25519", "cat ~/.ssh/dev_ed25519.pub"])
        same = ["Same key as yours. Make a second one.", "Dev Account"]
        self.assertEqual(seen["refused"][:2], [same, same], "the comment does not make it another key")
        self.assertEqual(seen["refused"][2][0], "Valid key")
        self.assertNotEqual(seen["refused"][2][1], "Dev Account", "a second key goes on")
        self.assertGreater(len(seen["links"]), 3)
        self.assertEqual({tuple(x) for x in seen["links"]}, {("_blank", "noopener")}, "a link must not replace the page")


@unittest.skipUnless(NODE, "node is needed to run the page scripts")
class ExampleAddressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.guide = scenario("guide")

    def test_every_example_address_gets_one_random_uncommon_network(self):
        first = self.guide["first"]
        prefix = self.guide["stored"]
        self.assertTrue(in_range(prefix), prefix)
        # Highlighted code splits an address into pieces of text; it is replaced whole. A longer number and the whole private range stay.
        self.assertEqual(first["code"], f"ping {prefix}1\nssh admin@{prefix}1\nAllowedIPs = 110.0.0.1/32, 10.0.0.0/8\n")  # privacy:allow inputs for the prefix check
        self.assertEqual(first["prose"], f"Examples use {prefix}0/24, the server at {prefix}1.")

    def test_every_page_of_a_visit_shows_the_same_network(self):
        self.assertEqual(self.guide["first"], self.guide["second"])

    def test_a_note_follows_each_command_with_an_example_address_and_no_other(self):
        first = self.guide["first"]
        self.assertEqual(first["notes"], ["This is NOT your IP. It's a random example address."])
        self.assertTrue(first["noteAfterBlock"])
        self.assertFalse(first["plainBlockNote"])

    def test_the_setup_page_is_left_alone(self):
        self.assertEqual(self.guide["setupPage"], "ping 10.0.0.1")

    def test_without_storage_or_with_a_foreign_value_each_page_still_gets_a_valid_network(self):
        results = scenario("guideNoStorage")["results"]
        prefixes = [re.fullmatch(r"ping (10\.\d+\.\d+\.)1", r).group(1) for r in results]
        self.assertTrue(all(in_range(p) for p in prefixes), prefixes)
        self.assertGreater(len(set(prefixes)), 150, "the network is not random")

    def test_the_notes_are_short(self):
        for script, var in (("example-addresses.js", "NOTE"), ("setup.js", "IP_NOTE")):
            note = re.search(r'var ' + var + r' = "([^"]+)";', read(os.path.join(SCRIPTS, script))).group(1)
            self.assertLessEqual(len(note.split()), 14, note)
            self.assertIn("IP", note)

    def test_the_script_makes_no_network_request_and_keeps_only_the_example_network(self):
        script = read(os.path.join(SCRIPTS, "example-addresses.js"))
        for forbidden in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "localStorage", "document.cookie", "innerHTML"):
            self.assertNotIn(forbidden, script)
        self.assertEqual(re.findall(r"sessionStorage\.setItem\(([^)]*)\)", script), ["KEY, prefix"])

    def test_the_site_loads_it(self):
        self.assertIn("assets/javascripts/example-addresses.js", read(os.path.join(ROOT, "mkdocs.yml")))


if __name__ == "__main__":
    unittest.main()
