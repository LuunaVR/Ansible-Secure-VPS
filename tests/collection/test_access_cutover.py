"""Behaviour of the secure-vps-access tool (the staged access cutover): rendered from the role's template and run with bash against fake system commands.
It proves that the rollback restores the previous SSH configuration, that the deadline is honoured, and that "confirm" refuses a session that does not
come from the tunnel (or from an address the key restriction would lock out) and changes nothing in that case."""
import base64
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from _helpers import ROOT, environment, find_bash, posix, render_value

TEMPLATE = os.path.join(ROOT, "roles", "access_cutover", "templates", "secure-vps-access.j2")
SUBNET = "10.0.0.0/24"
FAKE_WG_KEY = "A" * 43 + "="  # shaped like a WireGuard public key, but obviously not one


def render(**overrides):
    values = {
        "secure_vps_admin_user": "admin", "accounts_agent_user": "agent", "accounts_agent_enabled": False, "accounts_key_dir": "/etc/ssh/authorized_keys",
        "accounts_key_from": "10.0.0.2", "secure_vps_wireguard_manage": True, "secure_vps_tunnel_subnet": SUBNET, "ssh_hardening_service": "ssh",
        "access_cutover_confirm_minutes": 60, "secure_vps_access_state_dir": "/var/lib/secure-vps", "secure_vps_tunnel_iface": "wg0",
    }
    values.update(overrides)
    with open(TEMPLATE, encoding="utf-8") as fh:
        return environment(values, template_file=True).from_string(fh.read()).render(**values)


BASH = find_bash()
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "x" * 40 + " admin-key"


@unittest.skipUnless(BASH, "bash is not available")
class AccessToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.bin = os.path.join(self.dir, "bin")
        self.state = os.path.join(self.dir, "state")
        self.keys = os.path.join(self.dir, "keys")
        self.dropin = os.path.join(self.dir, "00-hardening.conf")
        self.log = os.path.join(self.dir, "calls.log")
        for d in (self.bin, os.path.join(self.state, "rollback"), self.keys):
            os.makedirs(d)
        self.fake("id", 'echo 0')
        self.fake("logger", "exit 0")
        # sshd -T prints what sshd enforces according to its files; anything else (sshd -t) accepts the configuration
        self.fake("sshd", f'[ "$1" = "-T" ] && cat "{posix(self.dir)}/sshd-settings"; exit 0')
        self.write("sshd-settings", f"port 22\npermitrootlogin no\npasswordauthentication no\nauthorizedkeysfile {posix(self.keys)}/%u\n")
        self.fake("systemctl", f'echo "systemctl $*" >> "{posix(self.log)}"')
        self.fake("install", 'src=${@: -2:1}; dst=${@: -1}; cp "$src" "$dst"')
        self.fake("python3", f'exec "{posix(sys.executable)}" "$@"')
        self.fake("who", f'cat "{posix(self.dir)}/who.txt" 2>/dev/null')
        self.fake("ss", f'cat "{posix(self.dir)}/ss.txt" 2>/dev/null')
        # passwd: "-S" reports the password status kept in pwstate (P = usable password, L = none); a plain call chooses a password unless passwd-fails exists
        self.fake("passwd", (
            f'if [ "$1" = "-S" ]; then echo "$2 $(cat "{posix(self.dir)}/pwstate") 2026-01-01 0 99999 7 -1"; exit 0; fi\n'
            f'echo "passwd $*" >> "{posix(self.log)}"\n'
            f'[ -f "{posix(self.dir)}/passwd-fails" ] && exit 10\n'
            f'echo P > "{posix(self.dir)}/pwstate"'
        ))
        self.write("pwstate", "P\n")
        self.sudoers = os.path.join(self.dir, "sudoers.d")
        os.makedirs(self.sudoers)
        self.fake("ufw", (
            f'case "$*" in\n'
            f'  "status") echo "Status: active" ;;\n'
            f'  "status numbered") cat "{posix(self.dir)}/ufw-numbered.txt" 2>/dev/null ;;\n'
            f'  "--force delete"*) echo "ufw $*" >> "{posix(self.log)}" ;;\n'
            f'esac'
        ))
        self.write("who.txt", "")
        self.write("ufw-numbered.txt", "Status: active\n\n     To                         Action      From\n"
                   "[ 1] 51820/udp                  ALLOW IN    Anywhere\n"
                   "[ 2] 22/tcp                     ALLOW IN    Anywhere                   # secure-vps: transitional ssh\n"
                   "[ 3] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # secure-vps: transitional ssh\n")
        self.write("admin-key", f'{KEY}\n')
        shutil.copy(os.path.join(self.dir, "admin-key"), os.path.join(self.keys, "admin"))
        self.script = self.render_to("tool.sh", render(accounts_key_dir=posix(self.keys)))

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def fake(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("#!/bin/bash\n" + body + "\n")
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    def render_to(self, name, text):
        self.write(name, text)
        return os.path.join(self.dir, name)

    def run_tool(self, *args, sudo_user="admin", tty="pts/0", script=None):
        """Runs the tool as sudo would. The terminal of the login session is found by walking up the process tree (see TerminalLookupTests, which
        runs that part for real against a fake process tree); here it is fixed, or absent when `tty` is empty."""
        env = dict(os.environ)
        env.update({"SECURE_VPS_STATE_DIR": posix(self.state), "SECURE_VPS_DROPIN": posix(self.dropin), "SECURE_VPS_SUDOERS_DIR": posix(self.sudoers), "SECURE_VPS_WG_PUB": posix(os.path.join(self.dir, "wg0.pub")), "TEST_TTY": tty or ""})
        env.pop("SUDO_USER", None)
        if sudo_user:
            env["SUDO_USER"] = sudo_user
        # The fake commands are put first on PATH inside bash: Git's bash puts its own /usr/bin ahead of any inherited PATH.
        program = ('PATH="$1:$PATH"; script=$2; shift 2; SECURE_VPS_ACCESS_SOURCED=1; . "$script"; '
                   'session_find() { [ -n "$TEST_TTY" ] && echo "4242 $TEST_TTY"; }; parent_of() { echo 4241; }; main "$@"')
        command = [BASH, "-c", program, "runner", posix(self.bin), posix(script or self.script), *args]
        done = subprocess.run(command, capture_output=True, text=True, env=env, timeout=60)
        return done.returncode, done.stdout + done.stderr

    def calls(self):
        return self.read(self.log) if os.path.exists(self.log) else ""

    def read(self, path):
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def rollback_point(self, previous):
        marker = "00-hardening.conf.prev" if previous is not None else "00-hardening.conf.absent"
        with open(os.path.join(self.state, "rollback", marker), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(previous or "")

    def set_session(self, host):
        self.write("who.txt", f"admin    pts/0        2026-12-10 12:00 ({host})\nother    pts/1        2026-12-10 12:01 (203.0.113.9)\n")

    # rendering and rollback

    def test_the_rendered_tool_is_valid_bash(self):
        done = subprocess.run([BASH, "-n", posix(self.script)], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_rollback_restores_the_previous_ssh_configuration_and_cancels_the_deadline(self):
        with open(self.dropin, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("hardened\n")
        self.rollback_point("original provider config\n")
        with open(os.path.join(self.state, "rollback", "deadline"), "w", encoding="utf-8") as fh:
            fh.write("1")
        rc, out = self.run_tool("rollback")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.read(self.dropin), "original provider config\n")
        self.assertIn("systemctl reload ssh", self.calls())
        self.assertFalse(os.path.exists(os.path.join(self.state, "rollback", "deadline")))
        self.assertNotIn("ufw", self.calls())  # the firewall is never touched

    def test_rollback_removes_the_hardening_when_there_was_none_before(self):
        shutil.copy(os.path.join(self.dir, "admin-key"), self.dropin)
        self.rollback_point(None)
        rc, out = self.run_tool("rollback")
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(self.dropin))

    def test_rollback_without_a_recorded_point_changes_nothing(self):
        shutil.copy(os.path.join(self.dir, "admin-key"), self.dropin)
        rc, out = self.run_tool("rollback")
        self.assertNotEqual(rc, 0)
        self.assertTrue(os.path.exists(self.dropin))

    def test_the_timer_rolls_back_only_after_the_deadline(self):
        shutil.copy(os.path.join(self.dir, "admin-key"), self.dropin)
        self.rollback_point(None)
        deadline = os.path.join(self.state, "rollback", "deadline")
        with open(deadline, "w", encoding="utf-8") as fh:
            fh.write("99999999999")
        rc, out = self.run_tool("tick")
        self.assertEqual(rc, 0, out)
        self.assertTrue(os.path.exists(self.dropin), "rolled back before the deadline")
        with open(deadline, "w", encoding="utf-8") as fh:
            fh.write("1")
        rc, out = self.run_tool("tick")
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(self.dropin), "not rolled back after the deadline")

    # confirm

    def test_confirm_from_a_tunnel_session_applies_the_restriction_and_closes_the_temporary_rule(self):
        self.set_session("10.0.0.2")
        with open(os.path.join(self.state, "rollback", "deadline"), "w", encoding="utf-8") as fh:
            fh.write("99999999999")
        rc, out = self.run_tool("confirm")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.read(os.path.join(self.keys, "admin")), f'from="10.0.0.2" {KEY}\n')
        self.assertTrue(os.path.exists(os.path.join(self.state, "access-confirmed")))
        self.assertIn("mode=tunnel", self.read(os.path.join(self.state, "access-confirmed")))
        calls = self.calls()
        self.assertIn("ufw --force delete 3", calls)  # highest number first, so the numbering stays valid
        self.assertLess(calls.index("ufw --force delete 3"), calls.index("ufw --force delete 2"))
        self.assertFalse(os.path.exists(os.path.join(self.state, "rollback", "deadline")))
        rc, out = self.run_tool("confirm")  # confirming twice is harmless and does not stack the restriction
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.read(os.path.join(self.keys, "admin")), f'from="10.0.0.2" {KEY}\n')

    def bootstrap_rule(self):
        path = os.path.join(self.sudoers, "secure-vps-bootstrap")
        self.write(os.path.join("sudoers.d", "secure-vps-bootstrap"), "admin ALL=(root) NOPASSWD: /usr/local/sbin/secure-vps-access confirm\n")
        return path

    def test_confirm_asks_for_the_administrator_password_when_there_is_none_and_then_removes_the_bootstrap_sudo_rule(self):
        self.set_session("10.0.0.2")
        self.write("pwstate", "L\n")
        rule = self.bootstrap_rule()
        rc, out = self.run_tool("confirm")
        self.assertEqual(rc, 0, out)
        self.assertIn("passwd admin", self.calls())
        self.assertIn("no password yet", out)
        self.assertFalse(os.path.exists(rule), "sudo must ask for the password from now on")
        self.assertTrue(os.path.exists(os.path.join(self.state, "access-confirmed")))

    def test_confirm_changes_nothing_when_no_password_could_be_set(self):
        self.set_session("10.0.0.2")
        self.write("pwstate", "L\n")
        self.write("passwd-fails", "")
        rule = self.bootstrap_rule()
        with open(os.path.join(self.state, "rollback", "deadline"), "w", encoding="utf-8") as fh:
            fh.write("99999999999")
        rc, out = self.run_tool("confirm")
        self.assertNotEqual(rc, 0)
        self.assertIn("nothing was changed", out)
        self.assertEqual(self.read(os.path.join(self.keys, "admin")), f"{KEY}\n")
        self.assertFalse(os.path.exists(os.path.join(self.state, "access-confirmed")))
        self.assertTrue(os.path.exists(os.path.join(self.state, "rollback", "deadline")), "the rollback stays armed")
        self.assertTrue(os.path.exists(rule), "the administrator must still be able to try again")
        self.assertNotIn("delete", self.calls())

    PROVIDER_SETTINGS = "port 22\npermitrootlogin yes\npasswordauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\n"

    def test_confirm_refuses_when_the_hardening_is_not_in_place_and_asks_for_no_password(self):
        # Rolled back, never applied because the run stopped, or a drop-in that sshd does not read: sshd's own settings tell, not the presence of a file.
        self.set_session("10.0.0.2")
        self.write("pwstate", "L\n")
        rule = self.bootstrap_rule()
        self.write("sshd-settings", self.PROVIDER_SETTINGS)
        rc, out = self.run_tool("confirm")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("Run the baseline again", out)
        self.assertNotIn("passwd", self.calls())
        self.assertNotIn("delete", self.calls(), "the public SSH rule must stay")
        self.assertEqual(self.read(os.path.join(self.keys, "admin")), f"{KEY}\n")
        self.assertFalse(os.path.exists(os.path.join(self.state, "access-confirmed")))
        self.assertTrue(os.path.exists(rule))

    def test_a_rollback_while_the_password_is_typed_is_not_confirmed(self):
        self.set_session("10.0.0.2")
        self.write("pwstate", "L\n")
        rule = self.bootstrap_rule()
        self.write("rolled-back", self.PROVIDER_SETTINGS)
        self.fake("passwd", (  # the timer fires during the prompt: the earlier settings are back when the password is set
            f'if [ "$1" = "-S" ]; then echo "$2 $(cat "{posix(self.dir)}/pwstate")"; exit 0; fi\n'
            f'cp "{posix(self.dir)}/rolled-back" "{posix(self.dir)}/sshd-settings"; echo P > "{posix(self.dir)}/pwstate"'
        ))
        rc, out = self.run_tool("confirm")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("Run the baseline again", out)
        self.assertNotIn("delete", self.calls(), "the public SSH rule must stay")
        self.assertFalse(os.path.exists(os.path.join(self.state, "access-confirmed")))
        self.assertTrue(os.path.exists(rule))

    def test_confirm_does_not_ask_for_a_password_that_already_exists(self):
        self.set_session("10.0.0.2")
        rc, out = self.run_tool("confirm")  # pwstate is P
        self.assertEqual(rc, 0, out)
        self.assertNotIn("passwd", self.calls())

    def test_status_shows_the_servers_wireguard_public_key_for_the_device(self):
        self.write("wg0.pub", FAKE_WG_KEY + "\n")
        rc, out = self.run_tool("status")
        self.assertEqual(rc, 0, out)
        self.assertIn("server WireGuard public key: " + FAKE_WG_KEY, out)

    def test_without_a_tunnel_status_shows_no_wireguard_key(self):
        script = self.render_to("public.sh", render(accounts_key_dir=posix(self.keys), secure_vps_wireguard_manage=False, accounts_key_from="", secure_vps_tunnel_subnet=""))
        self.write("wg0.pub", FAKE_WG_KEY + "\n")
        rc, out = self.run_tool("status", script=script)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("WireGuard", out)

    def connection(self, peer, pid=4242):
        self.write("ss.txt", f'0      0      192.0.2.10:22      198.51.100.7:50000  users:(("sshd-session",pid=777,fd=4))\n'
                             f'0      0      192.0.2.10:22      {peer}  users:(("sshd-session",pid={pid},fd=4))\n')

    def test_the_origin_comes_from_the_socket_table_when_there_is_no_login_record(self):
        self.connection("10.0.0.2:51234")
        rc, out = self.run_tool("confirm")
        self.assertEqual(rc, 0, out)
        self.assertTrue(os.path.exists(os.path.join(self.state, "access-confirmed")))

    def test_the_privileged_parent_holding_the_connection_is_recognised(self):
        self.connection("[::ffff:10.0.0.2]:51234", pid=4241)  # privacy:allow the IPv4-mapped form of the private test tunnel address
        rc, out = self.run_tool("confirm")
        self.assertEqual(rc, 0, out)

    def test_a_connection_of_another_process_is_not_taken_as_this_sessions_origin(self):
        self.write("ss.txt", '0      0      192.0.2.10:22      10.0.0.2:50000  users:(("sshd-session",pid=42420,fd=4))\n')
        rc, out = self.run_tool("confirm")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("could not tell where this session comes from", out)

    def test_the_socket_table_wins_over_the_login_record(self):
        self.connection("198.51.100.20:40000")
        self.set_session("10.0.0.2")
        rc, out = self.run_tool("confirm")
        self.assertNotEqual(rc, 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "access-confirmed")))

    def test_a_session_that_is_refused_is_never_asked_for_a_password(self):
        self.set_session("203.0.113.50")
        self.write("pwstate", "L\n")
        rc, _ = self.run_tool("confirm")
        self.assertNotEqual(rc, 0)
        self.assertNotIn("passwd", self.calls())

    def test_confirm_refuses_a_session_that_is_not_in_the_tunnel_and_changes_nothing(self):
        self.set_session("203.0.113.50")
        rc, out = self.run_tool("confirm")
        self.assertNotEqual(rc, 0)
        self.assertIn("tunnel", out)
        self.assertEqual(self.read(os.path.join(self.keys, "admin")), f"{KEY}\n")
        self.assertFalse(os.path.exists(os.path.join(self.state, "access-confirmed")))
        self.assertNotIn("delete", self.calls())

    def test_confirm_refuses_an_address_the_key_restriction_would_lock_out(self):
        self.set_session("10.0.0.5")  # in the tunnel network, but the key is restricted to .2
        rc, out = self.run_tool("confirm")
        self.assertNotEqual(rc, 0)
        self.assertIn("lock you out", out)
        self.assertEqual(self.read(os.path.join(self.keys, "admin")), f"{KEY}\n")
        self.assertFalse(os.path.exists(os.path.join(self.state, "access-confirmed")))

    def test_confirm_needs_the_administrator_through_sudo_in_a_terminal(self):
        self.set_session("10.0.0.2")
        for kwargs in ({"sudo_user": None}, {"sudo_user": "someone"}, {"tty": None}):
            rc, out = self.run_tool("confirm", **kwargs)
            self.assertNotEqual(rc, 0, kwargs)
        self.assertFalse(os.path.exists(os.path.join(self.state, "access-confirmed")))

    def test_without_a_tunnel_the_session_origin_is_not_restricted_to_the_tunnel_network(self):
        script = self.render_to("public.sh", render(accounts_key_dir=posix(self.keys), secure_vps_wireguard_manage=False, accounts_key_from="", secure_vps_tunnel_subnet=""))
        self.set_session("203.0.113.50")
        rc, out = self.run_tool("confirm", script=script)
        self.assertEqual(rc, 0, out)
        self.assertIn("mode=public", self.read(os.path.join(self.state, "access-confirmed")))
        self.assertEqual(self.read(os.path.join(self.keys, "admin")), f"{KEY}\n")  # no restriction was asked for

    # arming

    def test_arm_records_a_deadline_in_the_future_and_starts_the_timer(self):
        self.rollback_point("PermitRootLogin no\n")
        rc, out = self.run_tool("arm")
        self.assertEqual(rc, 0, out)
        deadline = int(self.read(os.path.join(self.state, "rollback", "deadline")).strip())
        self.assertGreater(deadline, int(time.time()) + 59 * 60)
        self.assertIn("systemctl enable --now secure-vps-access-rollback.timer", self.calls())

    def test_arm_that_cannot_start_the_timer_leaves_no_deadline_and_restores_the_previous_configuration(self):
        self.fake("systemctl", f'echo "systemctl $*" >> "{posix(self.log)}"; case "$1" in enable) exit 1 ;; esac')
        self.rollback_point("PermitRootLogin no\n")
        with open(self.dropin, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("PermitRootLogin prohibit-password\n")  # what the baseline just wrote
        rc, out = self.run_tool("arm")
        self.assertNotEqual(rc, 0, "it claimed a rollback that nothing will run")
        self.assertIn("could not be armed", out)
        self.assertNotIn("reverts automatically", out)
        self.assertFalse(os.path.exists(os.path.join(self.state, "rollback", "deadline")), "a deadline that no timer honours blocks every later run from arming")
        self.assertEqual(self.read(self.dropin), "PermitRootLogin no\n", "the hardening was left in place without a rollback")


class AdoptionTests(unittest.TestCase):
    """The adoption task of the access_cutover role: it evaluates the task's own `when` conditions and variables."""

    def adopts(self, **state):
        from _helpers import task_named
        task = task_named("access_cutover", "Adopt a host")
        marker = state.get("marker")  # None, or the recorded marker text
        values = {
            "secure_vps_wireguard_manage": state.get("tunnel", False),
            "access_cutover__mode": "tunnel" if state.get("tunnel", False) else "public",
            "access_cutover__marker_stat": {"stat": {"exists": marker is not None}},
            "access_cutover__marker_content": {"content": base64.b64encode((marker or "").encode()).decode()} if marker is not None else {},
            "access_cutover__armed": {"stat": {"exists": state.get("armed", False)}},
            "access_cutover__earlier": {"results": [{"stat": {"exists": e}} for e in state.get("earlier", (True, True))]},
            "access_cutover__ufw": {"stdout": state.get("ufw", "Status: active\n\nTo   Action   From\n51820/udp ALLOW Anywhere\n")},
        }
        env = environment(values)
        for name, expr in task["vars"].items():
            values[name] = render_value(expr, values) == "True"
        return all(bool(env.compile_expression(str(c))(**values)) for c in task["when"])

    def test_an_earlier_completed_host_without_a_tunnel_is_adopted(self):
        self.assertTrue(self.adopts(tunnel=False))

    def test_a_host_still_waiting_for_its_confirmation_is_never_adopted(self):
        self.assertFalse(self.adopts(tunnel=False, armed=True), "a second run inside the window must not mark it confirmed while the rollback is armed")
        self.assertFalse(self.adopts(tunnel=True, armed=True))

    def test_a_tunnel_host_is_adopted_only_when_public_ssh_is_closed(self):
        self.assertTrue(self.adopts(tunnel=True))
        self.assertFalse(self.adopts(tunnel=True, ufw="Status: active\n\n22/tcp ALLOW Anywhere\n"))
        self.assertFalse(self.adopts(tunnel=True, ufw="Status: inactive\n"))

    def test_nothing_is_adopted_before_the_hardening_exists_or_after_a_confirmation_for_the_same_mode(self):
        self.assertFalse(self.adopts(earlier=(True, False)))
        self.assertFalse(self.adopts(earlier=(False, False)))
        self.assertFalse(self.adopts(marker="mode=public\nconfirmed=1\n"))
        self.assertTrue(self.adopts(marker="mode=tunnel\nconfirmed=1\n"), "a confirmation for the other mode does not count")


if __name__ == "__main__":
    unittest.main()


class TerminalLookupTests(unittest.TestCase):
    """The session's terminal is found from the process tree, because sudo sets no variable for it (a real server showed that SUDO_TTY does not exist)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proc = os.path.join(self.tmp.name, "proc")
        os.makedirs(self.proc)
        with open(os.path.join(self.tmp.name, "tool.sh"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render())
        self.script = os.path.join(self.tmp.name, "tool.sh")

    def tearDown(self):
        self.tmp.cleanup()

    def process(self, pid, parent, title, comm=None):
        folder = os.path.join(self.proc, str(pid))
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "cmdline"), "wb") as fh:
            fh.write(title.replace(" ", "\0").encode() + b"\0" if not title.startswith("sshd") else title.encode() + b"\0")
        with open(os.path.join(folder, "stat"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("%d (%s) S %d 0 0 0 0\n" % (pid, comm or title.split()[0], parent))

    def lookup(self, start):
        env = dict(os.environ, SECURE_VPS_PROC=posix(self.proc))
        program = 'SECURE_VPS_ACCESS_SOURCED=1; . "$1"; session_tty "$2"'
        done = subprocess.run([BASH, "-c", program, "runner", posix(self.script), str(start)], capture_output=True, text=True, env=env, timeout=30)
        return done.returncode, done.stdout.strip()

    def test_a_command_run_by_sudo_in_an_ssh_session_finds_the_sessions_terminal(self):
        self.process(100, 1, "sshd: admin@pts/4", comm="sshd")
        self.process(200, 100, "-bash", comm="bash")
        self.process(300, 200, "sudo secure-vps-access confirm", comm="sudo")
        self.process(400, 300, "sudo secure-vps-access confirm", comm="sudo")
        self.assertEqual(self.lookup(400), (0, "pts/4"))

    def test_the_newer_openssh_process_title_is_recognised(self):
        self.process(100, 1, "sshd-session: admin@pts/12", comm="sshd-session")
        self.process(200, 100, "-bash", comm="bash")
        self.assertEqual(self.lookup(200), (0, "pts/12"))

    def test_a_session_without_a_terminal_is_not_accepted(self):
        self.process(100, 1, "sshd: admin@notty", comm="sshd")
        self.process(200, 100, "bash", comm="bash")
        self.assertEqual(self.lookup(200)[0], 1)

    def test_a_process_that_is_not_below_an_ssh_session_is_not_accepted(self):
        self.process(100, 1, "/sbin/init", comm="init")
        self.process(200, 100, "bash", comm="bash")
        self.assertEqual(self.lookup(200)[0], 1)

    def test_a_command_name_with_spaces_and_parentheses_does_not_break_the_walk(self):
        self.process(100, 1, "sshd: admin@pts/1", comm="sshd")
        self.process(200, 100, "odd", comm="a) b (c")
        self.assertEqual(self.lookup(200), (0, "pts/1"))

    def test_a_loop_in_the_process_table_ends_the_walk(self):
        self.process(500, 600, "bash", comm="bash")
        self.process(600, 500, "bash", comm="bash")
        self.assertEqual(self.lookup(500)[0], 1)

    def test_the_tool_no_longer_depends_on_a_variable_that_sudo_does_not_set(self):
        self.assertNotIn("SUDO_TTY", render())
