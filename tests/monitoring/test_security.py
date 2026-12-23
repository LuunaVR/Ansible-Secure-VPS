import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "roles", "monitoring_agent", "files"))
from vpsmon import security  # noqa: E402

CFG = {"admin_users": ["adm"], "agent_users": ["agent-user"], "allowed_sources": ["10.0.0.2", "10.0.0.3"],
       "expected_public_listeners": [], "expected_tunnel_listeners": [], "tunnel_prefix": "10.0.0.", "services": []}


class AuditLogTests(unittest.TestCase):
    """A thread that ends stops the whole watcher, so a missing audit log must not end this one."""

    EVENT = ('type=SYSCALL msg=audit(1.5:9): success=yes auid=1001 exe="/usr/bin/vi" key="sshd"\n'
             'type=PATH msg=audit(1.5:9): item=0 name="/etc/ssh/sshd_config" mode=0100644 nametype=NORMAL\n')

    def follow(self, before, after):
        """Titles the loop sends when the log holds `before` at the start (None: there is no file) and `after` is written 20 seconds later."""
        class Clock:
            now, written = 1000.0, False

            def time(self):
                return self.now

            def sleep(self, seconds):
                self.now += seconds
                if self.now >= 1020 and not self.written:
                    self.written = True
                    with open(path, "a", encoding="utf-8") as fh:
                        fh.write(after)
                if self.now > 1300:
                    raise InterruptedError
        sent = []
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "audit.log")
            if before is not None:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(before)
            with mock.patch.multiple(security, time=Clock(), AUDIT_LOG=path, emit=lambda ev: sent.append(ev["title"])):
                with self.assertRaises(InterruptedError):
                    security.audit_loop(CFG)
        return sent

    def test_only_events_after_the_start_are_reported(self):
        self.assertEqual(self.follow(self.EVENT, ""), [])
        self.assertEqual(self.follow(self.EVENT, self.EVENT), ["SSH Config Changed"])

    def test_a_missing_log_is_waited_for_and_read_from_its_first_line(self):
        self.assertEqual(self.follow(None, self.EVENT), ["SSH Config Changed"])


class SshTests(unittest.TestCase):
    def test_expected_agent_login_is_rate_limited_info(self):
        ev = security.classify_ssh("Accepted publickey for agent-user from 10.0.0.2 port 5 ssh2: ED25519 SHA256:x", CFG, {})[0]
        self.assertEqual((ev["severity"], ev["key"], ev["cooldown"]), ("info", "ssh-agent", 21600))

    def test_admin_login_info(self):
        ev = security.classify_ssh("Accepted publickey for adm from 10.0.0.3 port 5 ssh2", CFG, {})[0]
        self.assertEqual((ev["severity"], ev["key"]), ("info", "ssh-admin"))

    def test_unknown_user_or_source_is_critical(self):
        for msg in ("Accepted publickey for mallory from 10.0.0.2 port 1 ssh2", "Accepted publickey for adm from 203.0.113.9 port 1 ssh2"):
            self.assertEqual(security.classify_ssh(msg, CFG, {})[0]["severity"], "critical")

    def test_failed_publickey_warns(self):
        ev = security.classify_ssh("Failed publickey for adm from 10.0.0.2 port 7 ssh2", CFG, {})[0]
        self.assertEqual(ev["severity"], "warning")

    def test_refused_user(self):
        ev = security.classify_ssh("User root from 10.0.0.2 not allowed because none of user's groups are listed in AllowGroups", CFG, {})[0]
        self.assertEqual(ev["title"], "SSH Login Refused")

    def test_preauth_threshold(self):
        w = {}
        msg = "Connection closed by authenticating user adm 10.0.0.2 port 62662 [preauth]"
        self.assertEqual(security.classify_ssh(msg, CFG, w), [])
        self.assertEqual(security.classify_ssh(msg, CFG, w), [])
        self.assertEqual(security.classify_ssh(msg, CFG, w)[0]["title"], "Repeated Aborted Connections")

    def test_irrelevant_line_ignored(self):
        self.assertEqual(security.classify_ssh("Received disconnect from 10.0.0.2 port 1:11: disconnected by user", CFG, {}), [])


class HostileInputTests(unittest.TestCase):
    """A user name is chosen by whoever connects. It can hold spaces, look like another log line, carry a link or be very long."""

    FORGED = "x Accepted publickey for adm from 10.0.0.2 port 1"

    def fields(self, msg):
        return dict(security.classify_ssh(msg, CFG, {})[0]["fields"])

    def test_a_name_that_looks_like_a_login_does_not_turn_a_refusal_into_an_admin_login(self):
        ev = security.classify_ssh(f"Invalid user {self.FORGED} from 203.0.113.9 port 50000", CFG, {})[0]
        self.assertEqual((ev["title"], ev["severity"]), ("SSH Login Refused", "warning"))
        self.assertNotEqual(ev["key"], "ssh-admin")
        self.assertEqual(dict(ev["fields"])["Source"], "`203.0.113.9`")

    def test_a_name_that_looks_like_a_failure_is_still_one_failed_login_in_the_shared_group(self):
        ev = security.classify_ssh("Failed publickey for invalid user x Failed publickey for adm from 203.0.113.9 port 5 ssh2", CFG, {})[0]
        self.assertEqual(ev["title"], "SSH Login Failed")
        self.assertEqual(ev["key"], "ssh-fail-other")

    def test_the_source_is_the_last_from_not_one_inside_the_name(self):
        f = self.fields("Failed password for invalid user x from 10.0.0.5 from 203.0.113.9 port 22 ssh2")
        self.assertEqual(f["Source"], "`203.0.113.9`")
        self.assertEqual(f["User"], "`x from 10.0.0.5`")

    def test_a_line_that_only_contains_a_login_phrase_is_not_a_login(self):
        self.assertEqual(security.classify_ssh("Connection closed by invalid user Accepted publickey for adm from 10.0.0.2 port 1 203.0.113.9 port 5 [preauth]", CFG, {}), [])

    def test_markup_in_a_name_stays_inside_inline_code(self):
        self.assertEqual(self.fields("Invalid user [Verify](https://example.com/login) from 203.0.113.9 port 5")["User"], "`[Verify](https://example.com/login)`")
        self.assertEqual(self.fields("Invalid user a`b from 203.0.113.9 port 5")["User"], "`a'b`")

    def test_a_very_long_name_is_cut(self):
        self.assertLessEqual(len(self.fields("Invalid user " + "x" * 300 + " from 203.0.113.9 port 5")["User"]), 66)

    def test_many_different_names_share_one_cooldown_group(self):
        refused = {security.classify_ssh(f"Invalid user name{i} from 203.0.113.9 port 5", CFG, {})[0]["key"] for i in range(1000)}
        failed = {security.classify_ssh(f"Failed password for invalid user name{i} from 203.0.113.9 port 5 ssh2", CFG, {})[0]["key"] for i in range(1000)}
        self.assertEqual((refused, failed), ({"ssh-refused-other"}, {"ssh-fail-other"}))

    def test_a_configured_account_keeps_its_own_group_so_an_attack_on_it_is_not_lost_in_the_noise(self):
        self.assertEqual(security.classify_ssh("Failed publickey for adm from 203.0.113.9 port 5 ssh2", CFG, {})[0]["key"], "ssh-fail-adm")

    def test_a_ban_and_a_su_user_are_shown_as_inline_code(self):
        self.assertEqual(security.classify_misc("fail2ban-server", "[sshd] Ban 203.0.113.9", CFG)[0]["fields"], [("Address", "`203.0.113.9`")])
        self.assertEqual(security.classify_sudo_su("su", "(to root) adm on pts/0")[0]["fields"], [("By", "`adm`"), ("To", "`root`")])


class SudoSuTests(unittest.TestCase):
    def test_su_success_and_failure(self):
        self.assertEqual(security.classify_sudo_su("su", "(to root) adm on pts/0")[0]["title"], "Su Used")
        self.assertEqual(security.classify_sudo_su("su", "pam_unix(su:auth): authentication failure; logname= uid=1001 euid=0")[0]["severity"], "warning")

    def test_sudo_command_lines_are_not_forwarded(self):
        self.assertEqual(security.classify_sudo_su("sudo", "agent-user : PWD=/srv/x ; USER=root ; COMMAND=/usr/bin/secret --token abc"), [])

    def test_sudo_failure(self):
        self.assertEqual(security.classify_sudo_su("sudo", "adm : 3 incorrect password attempts ; PWD=/ ; USER=root")[0]["severity"], "warning")

    def test_the_title_names_the_program_that_failed(self):
        self.assertEqual(security.classify_sudo_su("sudo", "adm : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/ls")[0]["title"], "Sudo Failed")
        self.assertEqual(security.classify_sudo_su("su", "FAILED SU (to root) adm on pts/0")[0]["title"], "Su Failed")

    def test_the_command_line_does_not_decide_what_happened(self):
        for command in ("/usr/bin/grep 'authentication failure' /var/log/auth.log", "/usr/bin/echo (to root) adm on pts/0"):
            self.assertEqual(security.classify_sudo_su("sudo", f"adm : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND={command}"), [])

    def test_bans_that_fail2ban_restores_when_it_starts_are_not_new_bans(self):
        self.assertEqual(security.classify_misc("fail2ban-server", "fail2ban.actions [7]: NOTICE  [sshd] Restore Ban 203.0.113.9", CFG), [])
        self.assertEqual(security.classify_misc("fail2ban-server", "fail2ban.actions [7]: NOTICE  [sshd] Ban 203.0.113.9", CFG)[0]["title"], "Address Banned")

    def test_agent_access_and_ban(self):
        self.assertEqual(security.classify_misc("agent-access", "agent access revoked by adm", CFG)[0]["severity"], "warning")
        self.assertEqual(security.classify_misc("fail2ban-server", "[sshd] Ban 10.0.0.9", CFG)[0]["severity"], "critical")

    def test_a_ban_is_routine_where_ssh_is_public(self):
        ban = security.classify_misc("fail2ban-server", "[sshd] Ban 203.0.113.9", dict(CFG, tunnel_prefix=""))[0]
        self.assertEqual((ban["severity"], ban["cooldown"]), ("warning", 21600))


class AuditTests(unittest.TestCase):
    def rec(self, line):
        rtype, ts, eid, rest = security.parse_audit_line(line)
        return rtype, rest

    def test_summary_from_records(self):
        recs = [self.rec('type=PATH msg=audit(1.5:9): item=0 name="/etc/ssh/sshd_config.d/00-x.conf" inode=1'),
                self.rec('type=SYSCALL msg=audit(1.5:9): arch=c000003e syscall=257 success=yes exit=3 auid=1001 uid=0 exe="/usr/bin/install" key="sshd"')]
        key, uid, exe, paths, actions = security.audit_event_summary(recs)
        self.assertEqual((key, uid, exe), ("sshd", 1001, "/usr/bin/install"))
        self.assertEqual(paths, ["/etc/ssh/sshd_config.d/00-x.conf"])
        self.assertEqual(actions, {})  # no nametype in this record: nothing is claimed

    def test_created_deleted_and_modified_come_from_nametype(self):
        sc = 'type=SYSCALL msg=audit(1.5:9): success=yes auid=1001 exe="/usr/bin/x" key="cron"'
        created = [self.rec(sc),
                   self.rec('type=PATH msg=audit(1.5:9): item=1 name="/etc/cron.d/job" inode=1 mode=0100644 ouid=0 ogid=0 nametype=CREATE'),
                   self.rec('type=PATH msg=audit(1.5:9): item=0 name="/etc/cron.d/" inode=2 mode=040755 ouid=0 ogid=0 nametype=PARENT')]
        _, _, _, paths, actions = security.audit_event_summary(created)
        self.assertEqual((paths, actions), (["/etc/cron.d/job"], {"/etc/cron.d/job": {"created"}}))
        deleted = [self.rec(sc), self.rec('type=PATH msg=audit(1.5:9): item=1 name="/etc/cron.d/job" mode=0100644 nametype=DELETE')]
        self.assertEqual(security.audit_event_summary(deleted)[4], {"/etc/cron.d/job": {"deleted"}})
        modified = [self.rec(sc), self.rec('type=PATH msg=audit(1.5:9): item=0 name="/etc/cron.d/job" mode=0100644 nametype=NORMAL')]
        self.assertEqual(security.audit_event_summary(modified)[4], {"/etc/cron.d/job": {"modified"}})

    def test_rename_is_delete_of_the_old_name_and_create_of_the_new(self):
        recs = [self.rec('type=SYSCALL msg=audit(1.5:9): success=yes auid=1001 exe="/usr/bin/mv" key="sshd"'),
                self.rec('type=PATH msg=audit(1.5:9): item=2 name="/etc/ssh/a.tmp" mode=0100600 nametype=DELETE'),
                self.rec('type=PATH msg=audit(1.5:9): item=3 name="/etc/ssh/a" mode=0100600 nametype=CREATE')]
        self.assertEqual(security.audit_event_summary(recs)[4], {"/etc/ssh/a.tmp": {"deleted"}, "/etc/ssh/a": {"created"}})

    def test_directories_touched_as_containers_are_ignored(self):
        recs = [self.rec('type=SYSCALL msg=audit(1.5:9): success=yes auid=1001 exe="/usr/bin/touch" key="firewall"'),
                self.rec('type=PATH msg=audit(1.5:9): item=0 name="/etc/ufw/" mode=040755 nametype=NORMAL')]
        self.assertEqual(security.audit_event_summary(recs)[3], [])

    def test_bullets_show_what_happened_to_each_file(self):
        self.assertEqual(security.bullet("/etc/x", {"deleted", "created"}), "• /etc/x (created, deleted)")
        self.assertEqual(security.bullet("/etc/x", None), "• /etc/x")
        c = security.Coalescer(quiet=0)
        c.add("cron", "adm", "/usr/bin/vi", ["/etc/cron.d/a", "/etc/cron.d/b"], 1.0, {"/etc/cron.d/a": {"created"}, "/etc/cron.d/b": {"modified"}})
        self.assertEqual(c.ready(2.0)[0]["desc"], "• /etc/cron.d/a (created)\n• /etc/cron.d/b (modified)")

    def test_rule_loads_and_failures_are_ignored(self):
        self.assertIsNone(security.audit_event_summary([self.rec('type=SYSCALL msg=audit(1.5:9): success=yes auid=1001 exe="/usr/sbin/auditctl" key="sshd"')]))
        self.assertIsNone(security.audit_event_summary([self.rec('type=SYSCALL msg=audit(1.5:9): success=no auid=1001 exe="/usr/bin/vi" key="sshd"')]))

    def test_coalescer_waits_for_quiet_and_merges(self):
        c = security.Coalescer(quiet=90)
        c.add("sshd", "adm", "/usr/bin/install", ["/etc/ssh/a"], 100.0)
        c.add("sshd", "adm", "/usr/bin/sed", ["/etc/ssh/b"], 110.0)
        self.assertEqual(c.ready(150.0), [])
        out = c.ready(201.0)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["severity"], "warning")
        self.assertEqual(out[0]["title"], "SSH Config Changed")
        self.assertEqual(out[0]["desc"], "• /etc/ssh/a\n• /etc/ssh/b")
        self.assertEqual(dict((f[0], f[1]) for f in out[0]["fields"])["By"], "adm")

    def test_tool_working_files_and_parent_directories_are_dropped(self):
        paths = ["/root/.ansible/tmp/x/", "/etc/wireguard/", "/etc/wireguard/wg0.conf", "/root/.ansible/tmp/x/.source.conf", "/tmp/wgtest/a"]
        self.assertEqual(security.clean_paths(paths), ["/etc/wireguard/wg0.conf"])

    def test_change_with_only_working_files_is_not_reported(self):
        c = security.Coalescer(quiet=0)
        c.add("wireguard", "adm", "/usr/bin/python3", ["/root/.ansible/tmp/a/", "/tmp/b"], 1.0)
        self.assertEqual(c.ready(2.0), [])

    def test_routine_module_loads_by_the_system_are_not_reported(self):
        c = security.Coalescer(quiet=0)
        c.add("modules", security.SYSTEM_ACTOR, "/usr/bin/kmod", [], 1.0)
        self.assertEqual(c.ready(2.0), [])
        c.add("modules", "adm", "/usr/sbin/modprobe", [], 3.0)
        self.assertEqual(c.ready(4.0)[0]["title"], "Kernel Modules Changed")

    def test_many_files_are_summarised(self):
        c = security.Coalescer(quiet=0)
        c.add("cron", "adm", "/usr/bin/vi", [f"/etc/cron.d/j{i}" for i in range(9)], 1.0)
        desc = c.ready(2.0)[0]["desc"]
        self.assertEqual(desc.count("•"), 7)
        self.assertIn("and 3 more", desc)

    def test_info_keys_are_info(self):
        c = security.Coalescer(quiet=0)
        c.add("firewall", security.SYSTEM_ACTOR, "/usr/sbin/ufw", ["/etc/ufw/user.rules"], 1.0)
        self.assertEqual(c.ready(2.0)[0]["severity"], "info")

    def test_actor_name_unset(self):
        self.assertIn("system", security.actor_name(4294967295))


class ServiceAlternativeTests(unittest.TestCase):
    def runner(self, active):
        class R:
            def __init__(self, rc):
                self.returncode = rc
        return lambda cmd, *a, **k: R(0 if cmd[-1] in active else 3)

    def test_ssh_socket_is_satisfied_by_the_ssh_service_and_the_other_way_round(self):
        self.assertTrue(security.service_active("ssh.socket", run=self.runner({"ssh.service"})))
        self.assertTrue(security.service_active("ssh.socket", run=self.runner({"ssh.socket"})))
        self.assertTrue(security.service_active("ssh", run=self.runner({"ssh.socket"})))
        self.assertFalse(security.service_active("ssh.socket", run=self.runner(set())))

    def test_other_units_have_no_alternatives(self):
        self.assertFalse(security.service_active("auditd", run=self.runner({"ssh.service"})))
        self.assertTrue(security.service_active("auditd", run=self.runner({"auditd"})))

    def test_the_firewall_counts_as_running_only_when_ufw_says_so(self):
        # ufw.service runs once at boot and stays "active" after `ufw disable`
        def run(cmd, **kw):
            if cmd[0] == "systemctl":
                return mock.Mock(returncode=0)
            self.assertEqual((cmd, kw["env"]["LC_ALL"]), (["ufw", "status"], "C"))
            if isinstance(answer, Exception):
                raise answer
            return mock.Mock(returncode=answer[0], stdout=answer[1])
        for answer, want in (((0, "Status: active\n\nTo  Action  From\n"), True), ((0, "Status: inactive\n"), False), ((1, ""), False),
                             (FileNotFoundError(), False)):
            self.assertIs(security.service_active("ufw", run=run), want, answer)
        # Another ufw command that waits for an answer holds the lock: the setting says whether the firewall is on.
        answer = subprocess.TimeoutExpired("ufw", 30)
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(security, "UFW_CONF", os.path.join(folder, "ufw.conf")):
            self.assertIs(security.service_active("ufw", run=run), False)
            for setting, want in (("yes", True), ("no", False)):
                with open(security.UFW_CONF, "w", encoding="utf-8") as fh:
                    fh.write(f"# comment\nENABLED={setting}\nLOGLEVEL=low\n")
                self.assertIs(security.service_active("ufw", run=run), want)


class ListenerTests(unittest.TestCase):
    """A provider that assigns the address by DHCP leaves the DHCP client on udp:68. Before, that raised a critical alert on every such host."""

    SS = "\n".join([
        'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))',
        'udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*',
        'udp UNCONN 0 0 203.0.113.10%eth0:68 0.0.0.0:* users:(("systemd-network",pid=500,fd=20))',
        'tcp LISTEN 0 4096 10.0.0.1:19999 0.0.0.0:* users:(("netdata",pid=7,fd=5))',
        'tcp LISTEN 0 4096 127.0.0.1:8125 0.0.0.0:* users:(("netdata",pid=7,fd=6))',
    ])

    def listeners(self, text):
        class Done:
            stdout = text
        return security.public_listeners("10.0.0.", run=lambda *a, **k: Done())

    def test_the_dhcp_clients_own_socket_is_not_reported(self):
        public, tunnel = self.listeners(self.SS)
        self.assertEqual(public, {"tcp:22", "udp:51820"})
        self.assertEqual(tunnel, {"tcp:19999"})

    def test_an_ipv4_address_on_a_dual_stack_socket_is_that_address(self):
        line = 'tcp LISTEN 0 50 [::ffff:{}]:25575 *:* users:(("java",pid=9,fd=7)) uid:990 ino:5 sk:5'
        self.assertEqual(self.listeners(line.format("127.0.0.1")), (set(), set()))
        self.assertEqual(self.listeners(line.format("10.0.0.1")), (set(), {"tcp:25575"}))
        self.assertEqual(self.listeners(line.format("203.0.113.9")), ({"tcp:25575"}, set()))

    def test_another_program_on_udp_68_is_still_reported(self):
        public, _ = self.listeners('udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:(("nc",pid=900,fd=3))')
        self.assertEqual(public, {"udp:68"})

    def test_the_dhcp_client_on_another_port_is_still_reported(self):
        public, _ = self.listeners('udp UNCONN 0 0 0.0.0.0:5000 0.0.0.0:* users:(("systemd-network",pid=500,fd=21))')
        self.assertEqual(public, {"udp:5000"})


class ExpectedUdpProgramTests(unittest.TestCase):
    """A game server's Steam library opens UDP sockets on random ports at every start. Declared program + account pairs make those expected; nothing else."""

    PROGRAMS = [{"program": "gameserver.x86_64", "user": "game"}, {"program": "steamcmd", "user": "game"}]
    UIDS = {"game": 990, "other": 991, "root": 0}

    def listeners(self, text, programs=PROGRAMS):
        class Done:
            stdout = text
        return security.public_listeners("10.0.0.", run=lambda *a, **k: Done(), udp_programs=programs, uid_of=self.UIDS.get)[0]

    def line(self, port, name="gameserver.x86_", uid=990, proto="udp", addr="0.0.0.0"):
        owner = f' uid:{uid}' if uid else ''
        return f'{proto} UNCONN 0 0 {addr}:{port} 0.0.0.0:* users:(("{name}",pid=4000,fd=40)){owner} ino:123 sk:1'

    def test_the_programs_random_udp_ports_are_expected_on_any_address(self):
        text = "\n".join([self.line(41234, name="gameserver.x86_"), self.line(52345, name="gameserver.x86_", addr="[::]"), self.line(40000, name="steamcmd")])
        self.assertEqual(self.listeners(text), set())

    def test_the_name_is_compared_as_ss_shows_it_cut_to_15_characters(self):
        self.assertEqual(self.listeners(self.line(41234, name="gameserver.x86_")), set())
        self.assertEqual(security.udp_owners(self.PROGRAMS, self.UIDS.get), {("gameserver.x86_", 990), ("steamcmd", 990)})

    def test_the_same_name_under_another_account_is_still_reported(self):
        self.assertEqual(self.listeners(self.line(41234, name="steamcmd", uid=991)), {"udp:41234"})

    def test_a_root_owned_socket_is_never_matched(self):
        self.assertEqual(self.listeners(self.line(41234, name="steamcmd", uid=0)), {"udp:41234"})
        self.assertEqual(security.udp_owners([{"program": "steamcmd", "user": "root"}], self.UIDS.get), set())

    def test_an_account_that_does_not_exist_matches_nothing(self):
        self.assertEqual(self.listeners(self.line(41234, name="steamcmd", uid=990), programs=[{"program": "steamcmd", "user": "nobody-here"}]), {"udp:41234"})

    def test_tcp_from_the_same_program_is_still_reported(self):
        self.assertEqual(self.listeners(self.line(8080, name="steamcmd", proto="tcp").replace("UNCONN", "LISTEN")), {"tcp:8080"})

    def test_a_socket_shared_with_an_undeclared_program_is_still_reported(self):
        shared = 'udp UNCONN 0 0 0.0.0.0:41234 0.0.0.0:* users:(("steamcmd",pid=1,fd=3),("nc",pid=2,fd=3)) uid:990 ino:1 sk:1'
        self.assertEqual(self.listeners(shared), {"udp:41234"})

    def test_a_process_name_cannot_pretend_to_be_another_account(self):
        # a process chooses its own name: a quote in it hides the holder from the parser, and "uid:990" in it is not the socket's owner
        for holders in ('(""uid:990",pid=1,fd=3),("steamcmd",pid=2,fd=3)', '("steamcmd",pid=2,fd=3),(""uid:990",pid=1,fd=3)', '("x"y",pid=1,fd=3),("steamcmd",pid=2,fd=3)'):
            for owner in (" uid:991", ""):
                self.assertEqual(self.listeners(f"udp UNCONN 0 0 0.0.0.0:4444 0.0.0.0:* users:({holders}){owner} ino:1 sk:1"), {"udp:4444"}, holders + owner)
        cut = 'udp UNCONN 0 0 0.0.0.0:4444 0.0.0.0:* users:(("steamcmd",pid=2,fd=3),("uid:990\n",pid=1,fd=3)) uid:991 ino:1 sk:1'
        self.assertEqual(self.listeners(cut), {"udp:4444"})

    def test_without_declared_programs_nothing_changes(self):
        self.assertEqual(self.listeners(self.line(41234, name="steamcmd"), programs=[]), {"udp:41234"})


if __name__ == "__main__":
    unittest.main()
