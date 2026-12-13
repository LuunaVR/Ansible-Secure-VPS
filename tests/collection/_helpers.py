"""Helpers shared by the collection tests: a Jinja environment with the few Ansible-specific filters and tests the roles use, and a bash that can run a script.

The roles cannot be run under Ansible on every machine that runs these tests, so the conditions and templates that decide whether a run is safe are
evaluated here with the same expressions the tasks contain, instead of being copied into the tests."""
import base64
import os
import re
import shutil
import subprocess

import jinja2
import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def environment(values=None):
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True)
    env.filters["bool"] = lambda v: v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")
    env.filters["b64decode"] = lambda v: base64.b64decode(v).decode()
    env.filters["regex_replace"] = lambda v, pattern, repl="": re.sub(pattern, repl, str(v))
    env.filters["regex_escape"] = lambda v: re.escape(str(v))
    env.filters["regex_findall"] = lambda v, pattern: re.findall(pattern, str(v))
    env.filters["regex_search"] = lambda v, pattern: (lambda m: m.group(0) if m else None)(re.search(pattern, str(v)))
    env.filters["to_nice_json"] = lambda v, indent=1: __import__("json").dumps(v, indent=indent)
    env.tests["match"] = lambda v, pattern: re.match(pattern, str(v)) is not None
    env.tests["search"] = lambda v, pattern: re.search(pattern, str(v)) is not None
    values = values or {}
    env.globals["lookup"] = lambda kind, name: values[name]
    return env


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def role_tasks(role, entry="main"):
    with open(os.path.join(ROOT, "roles", role, "tasks", entry + ".yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def flatten(tasks):
    for task in tasks or []:
        yield task
        for key in ("block", "rescue", "always"):
            if key in task:
                yield from flatten(task[key])


def task_named(role, prefix, entry="main"):
    matches = [t for t in flatten(role_tasks(role, entry)) if str(t.get("name", "")).startswith(prefix)]
    assert matches, f"{role}: no task named '{prefix}'"
    return matches[0]


def role_defaults(role):
    path = os.path.join(ROOT, "roles", role, "defaults", "main.yml")
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def failed_conditions(task, values, item=None):
    """The `that` expressions of an assert task that are false for these variable values (the same expressions the role runs)."""
    env = environment(values)
    context = dict(values)
    if item is not None:
        context["item"] = item
    that = task["ansible.builtin.assert"]["that"]
    that = [that] if isinstance(that, str) else that
    return [expr for expr in that if not env.compile_expression(str(expr))(**context)]


def render_value(expression, values):
    """Render a '{{ ... }}' string from a task or a template with these variables."""
    return environment(values).from_string(expression).render(**values).strip()


def find_bash():
    """A bash that can run a script: the one on PATH, or the one that ships with Git."""
    candidates = [shutil.which("bash")]
    git = shutil.which("git")
    if git:
        candidates.append(os.path.join(os.path.dirname(os.path.dirname(git)), "bin", "bash.exe"))
    for path in candidates:
        if path and os.path.exists(path):
            try:
                done = subprocess.run([path, "-c", "echo ok; uname -s"], capture_output=True, text=True, timeout=30)
            except (OSError, subprocess.SubprocessError):
                continue
            if done.returncode == 0 and done.stdout.startswith("ok"):
                return path
    return None


def posix(path):
    path = path.replace("\\", "/")
    return "/" + path[0].lower() + path[2:] if len(path) > 1 and path[1] == ":" else path
