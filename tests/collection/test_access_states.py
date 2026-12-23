"""The access cutover over several runs of the baseline: what an interrupted, failed, repeated or later run leaves behind.

A model of one host runs the real tasks of ssh_hardening (their own conditions) with the real, rendered secure-vps-access tool against fake system commands.
`running.conf` is what the sshd daemon has loaded: like on a real host it changes only when sshd is reloaded, whatever the files say. Preflight's
own commands and expressions are run too, because it has to stop these cases before anything changes."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

from _helpers import ROOT, environment, find_bash, flatten, posix, read_text, role_defaults, role_tasks, task_named, value_of

BASH = find_bash()
KEYS = "/etc/ssh/authorized_keys"
DROPIN = "/etc/ssh/sshd_config.d/00-hardening.conf"
STATE = "/var/lib/secure-vps"
TOOL = "/usr/local/sbin/secure-vps-access"
PROVIDER = "permitrootlogin yes\npasswordauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\n"  # what the image had before


def env_for(values):
    env = environment(values)
    env.tests["changed"] = lambda result: bool(result.get("changed"))
    return env


def holds(conditions, values):
    conditions = conditions if isinstance(conditions, list) else [conditions]
    return all(env_for(values).compile_expression(str(c))(**values) for c in conditions)


class Interrupted(Exception):
    """The run was cut off (a dropped session, Ctrl-C): nothing after this point runs, not even the handlers."""


class Server:
    def __init__(self, folder, **variables):
        self.folder = folder
        self.values = {**role_defaults("access_cutover"), **role_defaults("ssh_hardening"), "ansible_check_mode": False, "accounts_key_from": "10.0.0.2",
                       "secure_vps_tunnel_subnet": "10.0.0.0/24", "ssh_hardening_service": "ssh", **variables}
        self.changed = []
        for name in ("etc", "state/rollback", "keys"):
            os.makedirs(os.path.join(folder, name))
        root = posix(folder)
        self.write("provider.conf", PROVIDER)
        self.write("running.conf", PROVIDER)
        self.write("keys/admin", "ssh-ed25519 AAAA admin-key\n")
        self.write("tool.sh", environment(self.values, template_file=True).from_string(read_text(os.path.join(ROOT, "roles", "access_cutover", "templates", "secure-vps-access.j2")))
                   .render(**{**self.values, "accounts_key_dir": KEYS}).replace(f"KEYDIR='{KEYS}'", f"KEYDIR='{KEYS}'; KEYFILES='{root}/keys'")
                   .replace('f="$KEYDIR/$u"', 'f="$KEYFILES/$u"'))  # the key files live in the test folder, sshd's setting names the real path
        settings = f'local f="{root}/etc/00-hardening.conf"; [ -f "$f" ] || f="{root}/provider.conf"'
        self.write("commands.sh", f"""# the system commands the tool uses, as shell functions
id() {{ echo 0; }}
logger() {{ :; }}
ufw() {{ :; }}
ss() {{ :; }}
who() {{ echo "admin pts/0 2026-12-10 12:00 (10.0.0.2)"; }}
mkdir() {{ if [ "${{@: -1}}" = /run/sshd ]; then rm -f "{root}/no-run-sshd"; else command mkdir "$@"; fi; }}
passwd() {{ [ "$1" = "-S" ] && echo "$2 P"; }}
python3() {{ "{posix(sys.executable)}" "$@"; }}
install() {{ cp "${{@: -2:1}}" "${{@: -1}}"; }}
sshd() {{
  [ ! -e "{root}/no-run-sshd" ] || return 255
  [ "$1" = "-T" ] || return 0
  {settings}
  while read -r key value; do case "$key" in ""|"#"*) ;; *) echo "${{key,,}} $value" ;; esac; done < "$f"
}}
systemctl() {{
  case "$1" in
    enable) [ ! -e "{root}/timer-fails" ] ;;
    reload|restart) [ ! -e "{root}/reload-fails" ] || return 1; {settings}; cp "$f" "{root}/running.conf" ;;
  esac
}}
""")

    def write(self, name, text):
        with open(os.path.join(self.folder, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def path(self, name):
        for prefix, folder in ((DROPIN, "etc/00-hardening.conf"), (STATE, "state"), (KEYS, "keys"), (TOOL, "tool.sh")):
            if name.startswith(prefix):
                return os.path.join(self.folder, *(folder + name[len(prefix):]).split("/"))
        return os.path.join(self.folder, "absent")

    def tool(self, *args):
        env = dict(os.environ, SECURE_VPS_STATE_DIR=posix(self.path(STATE)), SECURE_VPS_DROPIN=posix(self.path(DROPIN)), SUDO_USER="admin",
                   SECURE_VPS_SUDOERS_DIR=posix(self.folder))
        program = ('. "$1"; script=$2; shift 2; SECURE_VPS_ACCESS_SOURCED=1; . "$script"; '
                   'session_find() { echo "4242 pts/0"; }; parent_of() { echo 4241; }; main "$@"')
        done = subprocess.run([BASH, "-c", program, "runner", posix(self.folder) + "/commands.sh", posix(self.path(TOOL)), *args],
                              capture_output=True, text=True, env=env, timeout=60)
        return done.returncode, done.stdout + done.stderr

    def reload(self):
        """What the handler does: sshd reads its files again."""
        self.write("running.conf", read_text(self.path(DROPIN)) if self.exists(DROPIN) else PROVIDER)

    def exists(self, name):
        return os.path.exists(self.path(name))

    def running(self):
        return read_text(os.path.join(self.folder, "running.conf"))

    def template(self):
        text = read_text(os.path.join(ROOT, "roles", "ssh_hardening", "templates", "00-hardening.conf.j2"))
        return environment(self.values, template_file=True).from_string(text).render(**self.values)

    def ssh_hardening(self, stop_after=None, **variables):
        """Runs the role's tasks in order. `stop_after`: "write" or "arm" cuts the run off right after that step; "role" fails it in a later role."""
        self.values.update(variables)
        self.changed, notified = [], False
        for task in role_tasks("ssh_hardening"):
            if not holds(task.get("when", []), self.values):
                continue
            result, step = {"changed": False}, None
            if "ansible.builtin.stat" in task:
                result = {"stat": {"exists": self.exists(self.render(task["ansible.builtin.stat"]["path"]))}}
            elif "ansible.builtin.assert" in task:
                assert holds(task["ansible.builtin.assert"]["that"], self.values), task["name"]
            elif "ansible.builtin.copy" in task:
                copy = task["ansible.builtin.copy"]
                text = copy["content"] if "content" in copy else read_text(self.path(copy["src"]))
                result = self.put(self.path(self.render(copy["dest"])), text)
            elif "ansible.builtin.file" in task:
                target = self.path(self.render(task["ansible.builtin.file"]["path"]))
                result = {"changed": os.path.exists(target)}
                if result["changed"]:
                    os.remove(target)
            elif "ansible.builtin.template" in task:
                result = self.put(self.path(DROPIN), self.template(), write=not task.get("check_mode"))
                step = None if task.get("check_mode") else "write"
            elif "ansible.builtin.command" in task:
                code, output = self.tool(task["ansible.builtin.command"].split()[1])
                if code:
                    raise RuntimeError(f"exit {code}: {output}")
                result, step = {"changed": True}, "arm"
            elif "ansible.builtin.systemd_service" in task:
                self.reload()
                result = {"changed": task.get("changed_when", True) is not False}
            elif task.get("ansible.builtin.meta") == "flush_handlers":
                if notified:
                    self.reload()
                notified = False
            if "register" in task:
                self.values[task["register"]] = result
            if result.get("changed") and not task.get("check_mode"):
                self.changed.append(task["name"])
            notified = notified or bool("notify" in task and result.get("changed"))
            if step and step == stop_after:
                raise Interrupted
        if notified and stop_after != "role":  # handlers that were not flushed run at the end of the play, and not at all when a later role fails
            self.reload()

    def render(self, text):
        return environment(self.values).from_string(text).render(**self.values)

    @staticmethod
    def put(path, text, write=True):
        same = os.path.exists(path) and read_text(path) == text
        if write and not same:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        return {"changed": not same}

    def expire(self):
        self.write("state/rollback/deadline", "1\n")
        return self.tool("tick")

    def closing_message(self):
        """The messages the end of a run prints for the state the host is in."""
        values, shown = dict(self.values, access_cutover__marker=STATE + "/access-confirmed"), []
        for task in role_tasks("access_cutover", "status"):
            if "ansible.builtin.stat" in task:
                name = environment(values).from_string(task["ansible.builtin.stat"]["path"]).render(**values)
                values[task["register"]] = {"stat": {"exists": self.exists(name)}}
            elif holds(task["when"], values):
                shown.append(" ".join(environment(values).from_string(line).render(**values) for line in task["ansible.builtin.debug"]["msg"]))
        return shown


@unittest.skipUnless(BASH, "bash is not available")
class CutoverStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.server = Server(self.tmp.name)

    def assertHardened(self, message=None):
        self.assertIn("PermitRootLogin no", self.server.running(), message)

    def confirmed(self):
        """A host whose first run was confirmed (test_access_cutover.py covers the confirmation itself)."""
        self.server.ssh_hardening()
        self.server.write("state/access-confirmed", "mode=tunnel\nconfirmed=1\n")
        os.remove(self.server.path(STATE + "/rollback/deadline"))

    def test_sshd_runs_the_hardening_even_when_a_later_role_fails(self):
        self.server.ssh_hardening(stop_after="role")
        self.assertHardened("the file says hardened, but sshd still runs the old settings")
        self.server.ssh_hardening()
        self.assertEqual(self.server.changed, [], "a second run inside the window changes nothing")
        self.assertHardened()

    def test_a_rerun_after_an_interruption_before_the_reload_loads_the_hardening(self):
        with self.assertRaises(Interrupted):
            self.server.ssh_hardening(stop_after="write")
        self.assertNotIn("PermitRootLogin no", self.server.running())
        self.assertTrue(self.server.exists(STATE + "/rollback/deadline"), "a written hardening that nothing will revert")
        self.server.ssh_hardening()
        self.assertHardened()
        self.assertEqual(self.server.changed, [])

    def test_an_interruption_before_the_file_is_written_ends_quietly_when_the_time_runs_out(self):
        try:
            self.server.ssh_hardening(stop_after="arm")
        except Interrupted:
            pass
        self.assertFalse(self.server.exists(DROPIN), "the rollback must be armed before the drop-in is written")
        code, output = self.server.expire()
        self.assertEqual(code, 0, output)
        self.assertFalse(self.server.exists(STATE + "/rollback/deadline"))

    def test_a_timer_that_cannot_start_stops_the_run_without_a_new_configuration(self):
        self.server.write("timer-fails", "")
        with self.assertRaises(RuntimeError) as caught:
            self.server.ssh_hardening()
        self.assertIn("could not be armed", str(caught.exception))
        self.assertNotIn("could not be restored", str(caught.exception))
        self.assertFalse(self.server.exists(DROPIN))
        self.assertFalse(self.server.exists(STATE + "/rollback/deadline"))

    def test_a_rolled_back_hardening_cannot_be_confirmed(self):
        self.server.ssh_hardening()
        code, output = self.server.expire()
        self.assertEqual(code, 0, output)
        self.assertFalse(self.server.exists(DROPIN))
        code, output = self.server.tool("confirm")
        self.assertNotEqual(code, 0, output)
        self.assertIn("Run the baseline again", output)
        self.assertFalse(self.server.exists(STATE + "/access-confirmed"))

    def test_the_end_of_a_run_says_that_a_confirmed_host_has_to_be_confirmed_again(self):
        self.confirmed()
        self.assertEqual(self.server.closing_message(), [])
        self.server.ssh_hardening(secure_vps_ssh_group="other-group")
        messages = self.server.closing_message()
        self.assertEqual(len(messages), 1, "the changed hardening reverts by itself, and nothing says so")
        self.assertIn("secure-vps-access confirm", messages[0])
        self.assertIn("10 minutes", messages[0])

    def test_the_first_run_prints_only_the_pending_message(self):
        self.server.ssh_hardening()
        messages = self.server.closing_message()
        self.assertEqual(len(messages), 1)
        self.assertIn("Access cutover pending", messages[0])

    def test_a_run_without_changes_keeps_the_older_rollback_point(self):
        self.confirmed()
        self.server.ssh_hardening()
        self.assertEqual(self.server.changed, [])
        code, output = self.server.tool("rollback")
        self.assertEqual(code, 0, output)
        self.assertFalse(self.server.exists(DROPIN), "the rollback put the hardened file back instead of the state before it")
        self.assertEqual(self.server.running(), PROVIDER)

    def test_a_rollback_that_would_change_nothing_says_so_and_fails(self):
        self.confirmed()
        shutil.copy(self.server.path(DROPIN), self.server.path(STATE + "/rollback/00-hardening.conf.prev"))  # an older version recorded it on every run
        before = self.server.running()
        code, output = self.server.tool("rollback")
        self.assertEqual(code, 1, output)
        self.assertIn("nothing was changed", output)
        self.assertIn("recover-from-a-lockout", output)
        self.assertEqual(self.server.running(), before)
        self.assertTrue(self.server.exists(DROPIN))

    def test_the_timer_finishes_a_rollback_whose_reload_failed_and_does_not_repeat_it(self):
        self.server.ssh_hardening()
        self.server.write("reload-fails", "")
        code, _ = self.server.expire()
        self.assertNotEqual(code, 0)
        self.assertHardened("sshd was not reloaded")
        os.remove(os.path.join(self.server.folder, "reload-fails"))
        code, output = self.server.tool("tick")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.server.running(), PROVIDER)
        self.assertFalse(self.server.exists(STATE + "/rollback/deadline"), "the timer would repeat this every minute")


    def test_the_rollback_works_after_a_reboot_without_any_connection(self):
        # With socket activation /run/sshd exists only once somebody connected, and sshd checks nothing without it.
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                self.setUp()
                self.server.ssh_hardening()
                self.server.write("no-run-sshd", "")
                if interrupted:  # an earlier attempt put the file back and stopped there
                    os.remove(self.server.path(DROPIN))
                code, output = self.server.expire()
                self.assertEqual(code, 0, output)
                self.assertEqual(self.server.running(), PROVIDER)


def exit_code(source, *arguments):
    """The exit code of a small Python program that a task or the tool passes to `python3 -c`."""
    with mock.patch.object(sys, "argv", ["-c", *arguments]):
        try:
            exec(compile(source, "<python3 -c>", "exec"), {"__name__": "__main__"})
        except SystemExit as end:
            return end.code
    return 0


def run_argv(name, values):
    """The exit code of a preflight command that is a small Python program, run with the arguments the task gives it."""
    task = task_named("preflight", name)
    env = environment(values)
    values = dict(values, **{k: value_of(v, values) for k, v in task.get("vars", {}).items()})
    argv = [env.from_string(a).render(**values) if "{{" in a else a for a in task["ansible.builtin.command"]["argv"]]
    assert argv[:2] == ["python3", "-c"], argv[:2]
    return exit_code(*argv[2:])


class KeyRestrictionTests(unittest.TestCase):
    """The same rule in the tool and in preflight: a list that sshd refuses, or that allows no device, must be found before it is written into a key file."""

    REFUSED = ("10.0.0.2/24", "10.0.0.2,", ",10.0.0.2", "10.0.0.3,,10.0.0.2", "!", "0.0.0.0/0.0.0.0", "10.0.0.2/33")
    ACCEPTED = ("10.0.0.2", "10.0.0.2/32", "10.0.0.0/24", "10.0.0.*", "10.0.0.3,10.0.0.2", "!10.0.0.9,10.0.0.0/24")
    NO_PEER = ("10.0.0.3", "192.0.2.0/24", "!10.0.0.2,10.0.0.0/24")
    PEERS = [{"name": "laptop", "public_key": "A" * 43 + "=", "address": "10.0.0.2/32"}]

    def preflight(self, value, **overrides):
        exists = "preflight__wg_settings" in overrides
        values = {"accounts_key_from": value, "secure_vps_wireguard_manage": True, "wireguard_bootstrap_peers": self.PEERS, "preflight__wg_settings": {"skipped": True},
                  "preflight__wg_conf": {"stat": {"exists": exists}}, "preflight__old_tunnel": {"skipped": True}, "secure_vps_tunnel_subnet": "10.0.0.0/24", **overrides}
        return run_argv("Is accounts_key_from a list that sshd accepts", values)

    def test_preflight(self):
        for value in self.REFUSED:
            self.assertEqual(self.preflight(value), 3, value)
        for value in self.ACCEPTED:
            self.assertEqual(self.preflight(value), 0, value)
        for value in self.NO_PEER:
            self.assertEqual(self.preflight(value), 4, value)

    def test_a_device_that_the_existing_tunnel_does_not_have_does_not_count(self):
        # The configuration file is never rewritten, so a device that is only in the variables cannot connect.
        self.assertEqual(self.preflight("10.0.0.2", preflight__wg_settings={"stdout_lines": ["AllowedIPs = 10.0.0.3/32"]}), 4)

    def test_without_the_tunnel_an_address_inside_it_is_refused(self):
        def off(value, conf=(), subnet=""):
            return self.preflight(value, secure_vps_wireguard_manage=False, secure_vps_tunnel_subnet=subnet, preflight__old_tunnel={"stdout_lines": list(conf)})
        conf = ["Address = 10.0.0.1/24  # server"]
        for inside in ("10.0.0.2", "10.0.0.2/32", "10.0.0.0/24", "10.0.0.*", "10.0.0.2,10.0.0.3", "!203.0.113.9,10.0.0.2"):
            self.assertEqual(off(inside, conf), 5, inside)
            self.assertEqual(off(inside, subnet="10.0.0.0/24"), 5, inside)
            self.assertEqual(off(inside), 0, "no tunnel is known")
        for usable in ("203.0.113.9", "10.0.0.2,203.0.113.9", "10.0.1.2", "10.0.*", "10.0.0.0/8", "2001:db8::9"):  # privacy:allow made-up private networks
            self.assertEqual(off(usable, conf), 0, usable)
        self.assertEqual(off("10.0.0.2", ["Address = 2001:db8::1/64, 10.0.0.1/24"]), 5)

    def test_the_peers_of_an_existing_tunnel_count_and_unknown_peers_are_not_held_against_the_list(self):
        settings = {"stdout_lines": ["ListenPort = 51820", "AllowedIPs = 10.0.0.3/32, 2001:db8::3/128  # second device"]}
        self.assertEqual(self.preflight("10.0.0.3", preflight__wg_settings=settings), 0)
        self.assertEqual(self.preflight("10.0.0.3", preflight__wg_settings=settings, wireguard_bootstrap_peers=[]), 0)
        self.assertEqual(self.preflight("10.0.0.4", preflight__wg_settings=settings), 4)
        self.assertEqual(self.preflight("10.0.0.4", wireguard_bootstrap_peers=[]), 0)
        self.assertEqual(self.preflight("10.0.0.4", preflight__wg_settings={"stdout_lines": ["AllowedIPs = 10.0.0.0/24"]}), 0)
        self.assertEqual(self.preflight("203.0.113.9", secure_vps_wireguard_manage=False), 0)
        self.assertEqual(self.preflight("203.0.113.9/24", secure_vps_wireguard_manage=False), 3)

    @unittest.skipUnless(BASH, "bash is not available")
    def test_the_tool_uses_the_same_rule(self):
        text = environment(template_file=True).from_string(read_text(os.path.join(ROOT, "roles", "access_cutover", "templates", "secure-vps-access.j2"))).render(
            **{**role_defaults("access_cutover"), "ssh_hardening_service": "ssh"})
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "tool.sh"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            program = 'SECURE_VPS_ACCESS_SOURCED=1; . "$1"; python3() { printf "%s" "$2"; }; from_allows address list'  # prints the program it would run
            done = subprocess.run([BASH, "-c", program, "runner", posix(os.path.join(folder, "tool.sh"))], capture_output=True, text=True, timeout=60)
        self.assertIn("ipaddress", done.stdout, done.stderr)
        for value in self.ACCEPTED:
            self.assertEqual(exit_code(done.stdout, "10.0.0.2", value), 0, value)
        for value in self.REFUSED + self.NO_PEER:
            self.assertEqual(exit_code(done.stdout, "10.0.0.2", value), 1, value)


class PlaybookTests(unittest.TestCase):
    def test_handlers_of_every_role_run_when_the_baseline_stops_halfway(self):
        play = yaml.safe_load(read_text(os.path.join(ROOT, "playbooks", "baseline.yml")))[0]
        self.assertIs(play.get("force_handlers"), True)

    def test_every_preflight_command_also_runs_in_a_preview(self):
        for task in flatten(role_tasks("preflight")):
            if "ansible.builtin.command" in task:
                self.assertIs(task.get("check_mode"), False, task["name"])
                self.assertIs(task.get("changed_when"), False, task["name"])


if __name__ == "__main__":
    unittest.main()
