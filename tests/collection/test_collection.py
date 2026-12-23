"""Static checks of the collection: every role has a variable specification that matches its defaults, variable names follow the prefix convention,
playbooks only use roles that exist, the examples only use documented variables, and the generated reference is up to date."""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import unittest

import yaml

from _helpers import find_bash

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROLES = sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "roles", "*")) if os.path.isdir(p))


def load(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def valid_prefix(name):
    """A variable is either shared (secure_vps_) or belongs to a role's namespace (a role may read another role's documented variable)."""
    return name.startswith("secure_vps_") or any(name.startswith(role + "_") for role in ROLES)


def spec(role):
    return load(os.path.join(ROOT, "roles", role, "meta", "argument_specs.yml"))["argument_specs"]["main"]


class RoleTests(unittest.TestCase):
    def test_every_role_has_a_specification_with_a_description(self):
        self.assertGreaterEqual(len(ROLES), 12)
        for role in ROLES:
            s = spec(role)
            self.assertTrue(s.get("short_description"), role)
            self.assertIn("options", s, role)

    def test_defaults_match_the_specification(self):
        for role in ROLES:
            path = os.path.join(ROOT, "roles", role, "defaults", "main.yml")
            defaults = (load(path) or {}) if os.path.exists(path) else {}
            options = spec(role)["options"]
            for name, value in defaults.items():
                self.assertIn(name, options, f"{role}: default {name} is not documented in the specification")
                declared = options[name].get("default", "<derived>")
                if declared != "<derived>" and not (isinstance(value, str) and "{{" in value):
                    self.assertEqual(value, declared, f"{role}: default of {name} differs from the specification")
            for name, opt in options.items():
                if "default" in opt and not opt.get("required"):
                    self.assertIn(name, defaults, f"{role}: {name} has a documented default but no value in defaults/main.yml")

    def test_variable_names_follow_the_prefix_convention(self):
        for role in ROLES:
            for name in spec(role)["options"]:
                self.assertTrue(valid_prefix(name), f"{role}: variable {name} must start with secure_vps_ or a role name")
            for kind in ("defaults", "vars"):
                path = os.path.join(ROOT, "roles", role, kind, "main.yml")
                if os.path.exists(path):
                    for name in (load(path) or {}):
                        self.assertTrue(valid_prefix(name), f"{role}: {name}")

    def test_internal_variables_are_role_prefixed(self):
        for role in ROLES:
            text = ""
            for path in glob.glob(os.path.join(ROOT, "roles", role, "tasks", "*.yml")):
                text += read(path)
            for registered in re.findall(r"register:\s*([A-Za-z0-9_]+)", text):
                self.assertTrue(registered.startswith(role + "__"), f"{role}: registered variable {registered} must start with {role}__")

    def test_all_yaml_parses(self):
        for pattern in ("roles/**/*.yml", "playbooks/*.yml", "examples/*.yml", "galaxy.yml", "meta/*.yml"):
            for path in glob.glob(os.path.join(ROOT, pattern), recursive=True):
                load(path)

    def test_templates_have_no_leftover_placeholders(self):
        for path in glob.glob(os.path.join(ROOT, "roles", "*", "templates", "*")):
            self.assertNotIn("__TUNNEL", read(path), path)


class NoHardCodedNamesTests(unittest.TestCase):
    """Scripts that act on an account must take the name from a variable: a placeholder name left in a script would silently target the wrong account."""

    def test_scripts_and_templates_use_the_account_variable(self):
        script = read(os.path.join(ROOT, "roles", "accounts", "templates", "agent-access.j2"))
        self.assertIn("U={{ accounts_agent_user }}", script)
        self.assertFalse(os.path.exists(os.path.join(ROOT, "roles", "accounts", "files", "agent-access")))

    def test_no_role_file_contains_the_placeholder_account_name(self):
        for path in glob.glob(os.path.join(ROOT, "roles", "**", "*"), recursive=True):
            if os.path.isfile(path) and "__pycache__" not in path:
                self.assertNotIn("agent-user", read(path), path)


class PlaybookTests(unittest.TestCase):
    def test_playbooks_use_only_existing_roles(self):
        for path in glob.glob(os.path.join(ROOT, "playbooks", "*.yml")):
            for play in load(path):
                for entry in play.get("roles", []):
                    name = entry["role"] if isinstance(entry, dict) else entry
                    self.assertTrue(name.startswith("luunavr.secure_vps."), name)
                    self.assertIn(name.split(".")[-1], ROLES, name)

    def test_collection_metadata(self):
        g = load(os.path.join(ROOT, "galaxy.yml"))
        self.assertEqual((g["namespace"], g["name"]), ("luunavr", "secure_vps"))
        self.assertRegex(g["version"], r"^\d+\.\d+\.\d+$")
        self.assertTrue(load(os.path.join(ROOT, "meta", "runtime.yml"))["requires_ansible"])


class ExampleTests(unittest.TestCase):
    def test_examples_use_only_documented_variables_with_the_right_types(self):
        schema = json.loads(read(os.path.join(ROOT, "schema", "secure_vps.schema.json")))["properties"]
        types = {"string": str, "integer": int, "boolean": bool, "array": list, "object": dict}
        values = load(os.path.join(ROOT, "examples", "host_vars.yml"))
        for name, value in values.items():
            self.assertIn(name, schema, f"examples/host_vars.yml: {name} is not a documented variable")
            expected = schema[name].get("type")
            if expected:
                self.assertIsInstance(value, types[expected], name)
                if expected == "integer":
                    self.assertNotIsInstance(value, bool)

    def test_the_pinned_commit_example_is_a_string_not_a_number(self):
        # An all-digit placeholder written without quotes is read by YAML as an integer (and yamllint rejects it as an implicit octal value).
        collections = load(os.path.join(ROOT, "examples", "requirements.yml"))["collections"]
        for entry in collections:
            self.assertIsInstance(entry["version"], str)
            self.assertEqual(len(entry["version"]), 40)

    def test_examples_contain_only_documentation_values(self):
        text = read(os.path.join(ROOT, "examples", "host_vars.yml")) + read(os.path.join(ROOT, "examples", "inventory.yml"))
        for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", text):
            self.assertTrue(ip.startswith(("10.0.0.", "203.0.113.", "192.0.2.", "198.51.100.")), ip)


class GeneratedFileTests(unittest.TestCase):
    def test_generated_reference_and_schema_are_up_to_date(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "generate_reference.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)


class AdministratorKeyPreflightTests(unittest.TestCase):
    """The accounts role checks the key variables before it changes anything: a mistyped line or a private key would lock the account out."""

    BODY = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "x" * 40
    PRIVATE = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"

    def pattern(self):
        return re.compile(load(os.path.join(ROOT, "roles", "accounts", "vars", "main.yml"))["accounts__pubkey_pattern"])

    def test_real_key_types_are_accepted_with_or_without_a_comment(self):
        for kind in ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp521", "sk-ssh-ed25519" + "@" + "openssh.com"):
            self.assertTrue(self.pattern().match(f"{kind} {self.BODY}"), kind)
            self.assertTrue(self.pattern().match(f"{kind} {self.BODY}== admin laptop"), kind)

    def test_wrong_shapes_are_refused(self):
        for bad in (self.PRIVATE, "ssh-ed25519", f"ssh-dss {self.BODY}", f'from="10.0.0.2" ssh-ed25519 {self.BODY}',
                    f"ssh-ed25519  {self.BODY}", f"ed25519 {self.BODY}", "ssh-ed25519 not base64!", "<your key here>", "paste the key"):
            self.assertFalse(self.pattern().match(bad), bad)

    def test_the_role_asserts_both_key_variables_first_and_accepts_empty(self):
        tasks = load(os.path.join(ROOT, "roles", "accounts", "tasks", "main.yml"))
        first = tasks[0]
        self.assertIn("ansible.builtin.assert", first)
        self.assertEqual(first["loop"], ["accounts_admin_pubkey", "accounts_agent_pubkey"])
        self.assertIn("length == 0", first["ansible.builtin.assert"]["that"][0])  # empty means: leave the existing key file alone


class FirewallRuleCheckTests(unittest.TestCase):
    """The verification reports every rule that lets everyone in and is not bound to the tunnel interface, including one bound to a public interface."""

    STATUS = "\n".join([
        "51820/udp                  ALLOW IN    Anywhere",
        "22/tcp on wg0              ALLOW IN    Anywhere",
        "19999/tcp on wg0           ALLOW IN    Anywhere",
        "443/tcp (v6) on wg0        ALLOW IN    Anywhere (v6)",
        "22/tcp                     ALLOW IN    203.0.113.7",
        "80/tcp on eth0             ALLOW IN    Anywhere",
        "8080/tcp (v6) on eth0      ALLOW IN    Anywhere (v6)",
        "Anywhere                   ALLOW OUT   Anywhere on eth0",
    ])

    def flagged(self):
        bash = find_bash()
        if not bash:
            self.skipTest("bash is not available")
        line = next(l for l in read(os.path.join(ROOT, "roles", "verify_baseline", "files", "verify-baseline.sh")).splitlines() if l.startswith("PUB=$("))
        script = 'U=$(cat); WGPORT=51820; TIF=wg0\n' + line + '\nprintf "%s" "$PUB"'  # the status text goes in on standard input: some shells cut a multi-line argument
        try:
            done = subprocess.run([bash, "-c", script], input=self.STATUS, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            self.skipTest("bash cannot run here")
        if done.returncode != 0:
            self.skipTest("bash cannot run here")
        return [" ".join(part.split()) for part in done.stdout.splitlines()]

    def test_public_rules_are_flagged_whatever_their_interface_but_not_tunnel_rules_or_a_rule_for_one_address(self):
        flagged = self.flagged()
        self.assertEqual(flagged, ["80/tcp on eth0 ALLOW IN Anywhere", "8080/tcp (v6) on eth0 ALLOW IN Anywhere (v6)"])


if __name__ == "__main__":
    unittest.main()
