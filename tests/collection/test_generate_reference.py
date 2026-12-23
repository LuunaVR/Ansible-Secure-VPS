"""The generator that turns the roles' argument specifications into the JSON Schema."""
import importlib.util
import os
import unittest

from _helpers import ROOT

SPEC = importlib.util.spec_from_file_location("generate_reference", os.path.join(ROOT, "tools", "generate_reference.py"))
generator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(generator)


class ChoicesTests(unittest.TestCase):
    def test_the_choices_of_a_list_belong_to_its_entries(self):
        # "enum" on the list itself would mean that the whole list must equal one of the words, so every real value would be refused.
        schema = generator.build_schema(generator.load_specs())["properties"]["monitoring_agent_components"]
        self.assertNotIn("enum", schema)
        self.assertIn("security", schema["items"]["enum"])
        self.assertEqual(schema["items"]["type"], "string")
        self.assertLessEqual(set(schema["default"]), set(schema["items"]["enum"]))

    def test_the_choices_of_a_single_value_stay_on_the_value(self):
        self.assertEqual(generator.option_schema("x", {"type": "str", "choices": ["a", "b"]}), {"type": "string", "enum": ["a", "b"]})


if __name__ == "__main__":
    unittest.main()
