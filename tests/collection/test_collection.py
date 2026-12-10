"""Static checks of the collection: every role has a variable specification that matches its defaults, variable names follow the prefix convention,
playbooks only use roles that exist, the examples only use documented variables, and the generated reference is up to date."""
import glob
import json
import os
import re
import subprocess
import sys
import unittest

import yaml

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

    def test_examples_contain_only_documentation_values(self):
        text = read(os.path.join(ROOT, "examples", "host_vars.yml")) + read(os.path.join(ROOT, "examples", "inventory.yml"))
        for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", text):
            self.assertTrue(ip.startswith(("10.0.0.", "203.0.113.", "192.0.2.", "198.51.100.")), ip)


class GeneratedFileTests(unittest.TestCase):
    def test_generated_reference_and_schema_are_up_to_date(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "generate_reference.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)


if __name__ == "__main__":
    unittest.main()
