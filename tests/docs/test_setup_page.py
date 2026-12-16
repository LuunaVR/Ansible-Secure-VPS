"""The setup page (docs/assets/javascripts/setup.js): every setting it writes must exist in the schema, and the release it pins must be well formed."""
import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
JS = os.path.join(ROOT, "docs", "assets", "javascripts", "setup.js")
RELEASE = os.path.join(ROOT, "docs", "assets", "javascripts", "setup-release.js")
SCHEMA = os.path.join(ROOT, "schema", "secure_vps.schema.json")
CSS = os.path.join(ROOT, "docs", "assets", "stylesheets", "extra.css")

# A setting name starts with one of the collection's role prefixes.
SETTING = re.compile(r"\b((?:secure_vps|accounts|monitoring_agent|monitoring_netdata|wireguard_bootstrap|verify_baseline|ssh_hardening|base_packages|auditd|sysstat_tuning|access_cutover)_[a-z0-9_]+)\b")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def usable_bash():
    """A bash that can run a command: the one on PATH, or the one that ships with Git (on Windows the one on PATH can be a WSL stub)."""
    candidates = [shutil.which("bash")]
    git = shutil.which("git")
    if git:
        candidates.append(os.path.join(os.path.dirname(os.path.dirname(git)), "bin", "bash.exe"))
    for path in candidates:
        if path and os.path.exists(path):
            try:
                if subprocess.run([path, "-c", "echo ok"], capture_output=True, text=True, timeout=30).stdout.startswith("ok"):
                    return path
            except (OSError, subprocess.SubprocessError):
                continue
    return None


BASH = usable_bash()


class SetupPageTests(unittest.TestCase):
    def test_every_setting_the_page_writes_is_in_the_schema(self):
        properties = json.loads(read(SCHEMA))["properties"]
        used = set(SETTING.findall(read(JS)))
        self.assertTrue(used, "no settings found in the page script")
        unknown = sorted(name for name in used if name not in properties)
        self.assertEqual(unknown, [], f"settings written by the setup page that are not in the schema: {unknown}")

    def test_every_setting_a_role_requires_is_written_by_the_page(self):
        # A setting that has no default and that a role requires must be in the file the page builds, or the first run stops at the input checks.
        properties = json.loads(read(SCHEMA))["properties"]
        required = sorted(name for name, spec in properties.items() if "x-required-by-roles" in spec)
        self.assertTrue(required, "the schema lists no required setting, so this check would pass for nothing")
        script = read(JS)
        missing = [name for name in required if 'L.push("' + name + ":" not in script]
        self.assertEqual(missing, [], f"settings a role requires that the setup page never writes: {missing}")

    def net_check(self):
        found = re.search(r"var NET_RE = /(.+)/;", read(JS))
        self.assertTrue(found, "NET_RE is not defined in the page script")
        return re.compile(found.group(1).replace("\\/", "/"))

    def test_the_tunnel_network_box_accepts_only_a_private_24(self):
        # the same rule the preflight role applies: a private /24 network address
        check = self.net_check()
        for good in ("10.0.0.0/24", "10.250.254.0/24", "192.168.7.0/24", "172.16.0.0/24", "172.31.255.0/24"):  # privacy:allow inputs for the network check
            self.assertTrue(check.match(good), good)
        for bad in ("10.0.0.1/24", "10.0.0.0/23", "10.256.0.0/24", "172.32.0.0/24", "192.169.0.0/24", "203.0.113.0/24", "10.0.0.0/24 "):  # privacy:allow inputs for the network check
            self.assertFalse(check.match(bad), bad)

    def test_the_random_network_is_valid_and_avoids_the_ranges_home_networks_use(self):
        found = re.search(r'return "10\." \+ \((\d+) \+ r\[0\] % (\d+)\) \+ "\." \+ \((\d+) \+ r\[1\] % (\d+)\) \+ "\.0/24";', read(JS))
        self.assertTrue(found, "randomNet() no longer has the expected shape")
        base2, span2, base3, span3 = map(int, found.groups())
        second, third = range(base2, base2 + span2), range(base3, base3 + span3)
        self.assertGreaterEqual(second.start, 64, "10.0.x.x to 10.63.x.x are common on home routers and VPN apps")
        self.assertLessEqual(second.stop - 1, 255)
        self.assertGreaterEqual(third.start, 0)
        self.assertLessEqual(third.stop - 1, 255)
        check = self.net_check()
        for a in (second.start, second.stop - 1):
            for b in (third.start, third.stop - 1):
                self.assertTrue(check.match(f"10.{a}.{b}.0/24"))

    def test_the_tunnel_addresses_come_from_that_network_and_none_is_fixed(self):
        script = read(JS)
        self.assertIn('return prefix() + ".1";', script, "the server takes the .1 address of the network")
        self.assertIn('return prefix() + ".2";', script, "the device takes .2")
        self.assertIn('L.push("secure_vps_tunnel_subnet: " + S.subnet);', script)
        self.assertEqual(re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", script), [], "a fixed address is in the page script")

    def test_the_tunnel_comes_up_before_apply_and_the_provider_firewall_after_confirm(self):
        body = re.search(r"function steps\(\) \{(.*?)\n  \}", read(JS), re.S).group(1)
        with_tunnel = re.search(r'S\.wg \? \[([^\]]*)\]', body).group(1)
        order = re.findall(r'"(\w+)"', with_tunnel)
        self.assertLess(order.index("tunnel"), order.index("run"))
        self.assertLess(order.index("run"), order.index("confirm"))
        self.assertLess(body.index('"verify"'), body.index('a.push("firewall")'))
        self.assertLess(body.index('a.push("firewall")'), body.index('"reboot"'))

    def test_the_install_commands_wait_for_the_package_lock(self):
        script = read(JS)
        self.assertRegex(script, r'var APT = "sudo apt-get -o DPkg::Lock::Timeout=\d{3,} ";')
        self.assertNotIn('"sudo apt-get update', script)
        self.assertNotIn("sudo apt-get install", script)

    @unittest.skipUnless(shutil.which("node") and BASH, "node and bash are needed to run the command")
    def test_the_device_lines_command_prints_a_working_tunnel_section(self):
        script = read(JS)
        start = script.index('b.appendChild(code("printf')
        expression = script[start + len("b.appendChild(code("):script.index("));", start)]
        program = ("var S = {subnet: process.argv[1]}; function prefix() { return S.subnet.replace(/\\.0\\/24$/, ''); }"
                   " function tunnelServer() { return prefix() + '.1'; } function tunnelDevice() { return prefix() + '.2'; }"
                   " var WG_PORT = 51820; process.stdout.write(" + expression + ");")
        command = subprocess.run(["node", "-e", program, "10.0.0.0/24"], capture_output=True, text=True, timeout=60)
        self.assertEqual(command.returncode, 0, command.stderr)
        fakes = 'hostname() { echo "203.0.113.10 10.0.0.1 "; }; cat() { echo "SERVER_PUBLIC_KEY"; }; '
        done = subprocess.run([BASH, "-c", fakes + command.stdout], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.splitlines(), ["Address = 10.0.0.2/32", "", "[Peer]", "PublicKey = SERVER_PUBLIC_KEY",
                                                    "AllowedIPs = 10.0.0.1/32", "Endpoint = 203.0.113.10:51820", "PersistentKeepalive = 25"])

    def test_every_kind_of_text_box_the_page_makes_has_a_style(self):
        # A box of a type that no rule styles is drawn by the browser: tiny, no border, a different colour (a masked box once was).
        script, css = read(JS), read(CSS)
        made = set(re.findall(r'"(text|password)"', " ".join(re.findall(r'h\("input",[^\n]*', script))))
        self.assertTrue(made, "the page makes no boxes, so this check would pass for nothing")
        unstyled = sorted(kind for kind in made if 'input[type="' + kind + '"]' not in css)
        self.assertEqual(unstyled, [], f"text box types that extra.css does not style: {unstyled}")

    def test_the_on_look_of_a_toggle_is_not_overridden_by_the_look_of_a_button(self):
        # "On" must come after, and be as specific as, the rules that style the choice and addon buttons, or it never shows (it once did not).
        css = read(CSS)
        on = css.find('.wizard button[aria-pressed="true"]')
        self.assertNotEqual(on, -1, "the rule for a button that is on is missing, or is a bare attribute selector that loses to the button rules")
        self.assertNotIn('.wizard [aria-pressed="true"]', css)
        for earlier in (".wizard .wiz-choice button", ".wizard .wiz-chips button", ".wizard .wiz-seg button"):
            self.assertIn(earlier, css)
            self.assertLess(css.find(earlier), on, f"{earlier} comes after the rule for a button that is on")

    def test_every_optional_step_can_be_skipped_and_nothing_else_can(self):
        script = read(JS)
        addons = re.search(r"on: \{([^}]*)\}", script).group(1)
        with_a_step = sorted(name for name in re.findall(r"(\w+):", addons) if re.search(r"BUILD\." + name + r" = function", script))
        skippable = sorted(re.findall(r"(\w+): true", re.search(r"var OPTIONAL = \{([^}]*)\}", script).group(1)))
        self.assertTrue(with_a_step)
        self.assertEqual(skippable, with_a_step, "the steps that belong to an addon and the steps that can be skipped differ")
        self.assertNotIn("Add later", script)
        self.assertEqual(script.count("Skip This Addon"), 3, "the button and the two error messages that name it")

    def test_the_links_are_hidden_on_screen_without_a_button_to_show_them(self):
        script = read(JS)
        self.assertIn("hide(", script)
        self.assertNotIn("Show Links", script)
        for secret in ("Ping Link", "label: c[1]"):
            self.assertRegex(script, re.escape(secret) + r"[^\n]*secret: true", f"the box {secret!r} is not masked")

    def test_the_peer_fields_exist_in_the_schema(self):
        peer = json.loads(read(SCHEMA))["properties"]["wireguard_bootstrap_peers"]["items"]["properties"]
        for field in ("name", "public_key", "address"):
            self.assertIn(field, peer)
            self.assertIn(field + ":", read(JS))

    def test_the_pinned_release_is_a_full_commit_id_and_a_tag(self):
        text = read(RELEASE)
        commit = re.search(r'commit:\s*"([^"]*)"', text)
        tag = re.search(r'tag:\s*"([^"]*)"', text)
        self.assertTrue(commit and re.fullmatch(r"[0-9a-f]{40}", commit.group(1)), "commit must be a full 40-character commit id")
        self.assertTrue(tag and re.fullmatch(r"v\d+\.\d+\.\d+", tag.group(1)), "tag must look like v1.2.3")

    def test_the_page_makes_no_network_request_and_stores_nothing(self):
        script = read(JS)
        for forbidden in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "localStorage", "sessionStorage", "document.cookie", "innerHTML", "location.hash", "location.search"):
            self.assertNotIn(forbidden, script, f"setup.js must not use {forbidden}")


if __name__ == "__main__":
    unittest.main()
