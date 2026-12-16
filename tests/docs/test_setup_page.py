"""The setup page (docs/assets/javascripts/setup.js): every setting it writes must exist in the schema, and the release it pins must be well formed."""
import json
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
JS = os.path.join(ROOT, "docs", "assets", "javascripts", "setup.js")
RELEASE = os.path.join(ROOT, "docs", "assets", "javascripts", "setup-release.js")
SCHEMA = os.path.join(ROOT, "schema", "secure_vps.schema.json")

# A setting name starts with one of the collection's role prefixes.
SETTING = re.compile(r"\b((?:secure_vps|accounts|monitoring_agent|monitoring_netdata|wireguard_bootstrap|verify_baseline|ssh_hardening|base_packages|auditd|sysstat_tuning|access_cutover)_[a-z0-9_]+)\b")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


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

    def test_the_tunnel_addresses_the_page_uses_lie_inside_the_network_it_writes(self):
        script = read(JS)

        def constant(name):
            found = re.search(name + r'\s*=\s*"([^"]+)"', script)
            self.assertTrue(found, f"{name} is not defined in the page script")
            return found.group(1)

        subnet, server, device = constant("TUNNEL_SUBNET"), constant("TUNNEL_SERVER"), constant("TUNNEL_DEVICE")
        # the same rule the preflight role applies: a private /24 network address
        self.assertRegex(subnet, r"^(10\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3})\.0/24$")
        prefix = subnet.rsplit(".", 1)[0] + "."
        self.assertTrue(server.startswith(prefix) and server.endswith(".1"), "the server takes the .1 address of the network")
        self.assertTrue(device.startswith(prefix) and not device.endswith((".0", ".1", ".255")), "the device address is a host address of the network, not the server's")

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
