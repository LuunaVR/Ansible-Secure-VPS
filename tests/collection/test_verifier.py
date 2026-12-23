"""The verification script: syntax, and the parts of it that decide whether a valid configuration is reported as a failure. The pieces are cut out of the
real script (not copied) and run with bash against firewall status text, so a change to the script is what is being tested."""
import os
import subprocess
import unittest

from _helpers import ROOT, find_bash, read_text

SCRIPT = os.path.join(ROOT, "roles", "verify_baseline", "files", "verify-baseline.sh")
BASH = find_bash()

STATUS = "\n".join([
    "51820/udp                  ALLOW IN    Anywhere",
    "22/tcp on wg0              ALLOW IN    Anywhere",
    "19999/tcp on wg0           ALLOW IN    Anywhere",
    "5432/tcp on wg0            ALLOW IN    Anywhere",
    "5432/tcp (v6) on wg0       ALLOW IN    Anywhere (v6)",
    "9999/tcp on wg0            ALLOW IN    Anywhere",
    "443/tcp                    ALLOW IN    Anywhere",
    "443/tcp (v6)               ALLOW IN    Anywhere (v6)",
    "80/tcp on eth0             ALLOW IN    Anywhere",
    "8080/tcp                   ALLOW IN    Anywhere",
])


def between(start, stop):
    """The lines of the verification script from the first line that starts with `start` up to (not including) the first later line that starts with `stop`."""
    lines = read_text(SCRIPT).splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith(start))
    last = next(i for i in range(first + 1, len(lines)) if lines[i].startswith(stop))
    return "\n".join(lines[first:last])


@unittest.skipUnless(BASH, "bash is not available")
class VerifierTests(unittest.TestCase):
    def run_bash(self, script, status=STATUS):
        done = subprocess.run([BASH, "-c", "U=$(cat)\n" + script], input=status, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_the_script_is_valid_bash(self):
        done = subprocess.run([BASH, "-n", SCRIPT.replace("\\", "/")], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)

    def exposure(self, services, status=STATUS, tunnel="yes", port=51820):
        script = f'WGPORT={port}; TIF=wg0; TUNNEL={tunnel}; SERVICES="{services}"\n' + between("PUB=$(", '[ -z "$PUB" ]') + '\nprintf "%s" "$PUB"'
        return [" ".join(line.split()) for line in self.run_bash(script, status).splitlines()]

    def test_a_declared_public_service_is_expected_and_everything_else_public_is_still_reported(self):
        self.assertEqual(self.exposure(""), ["443/tcp ALLOW IN Anywhere", "443/tcp (v6) ALLOW IN Anywhere (v6)", "80/tcp on eth0 ALLOW IN Anywhere", "8080/tcp ALLOW IN Anywhere"])
        self.assertEqual(self.exposure("tcp:443:public"), ["80/tcp on eth0 ALLOW IN Anywhere", "8080/tcp ALLOW IN Anywhere"])

    def test_a_tunnel_only_declaration_does_not_excuse_a_public_rule(self):
        self.assertIn("443/tcp ALLOW IN Anywhere", self.exposure("tcp:443:tunnel-only"))

    def test_a_declared_port_on_another_protocol_is_not_excused(self):
        self.assertIn("443/tcp ALLOW IN Anywhere", self.exposure("udp:443:public"))

    def test_a_limit_rule_is_public_too_except_the_baselines_own_ssh_rule_without_a_tunnel(self):
        status = "22/tcp                     LIMIT IN    Anywhere\n22/tcp (v6)                LIMIT IN    Anywhere (v6)\n3306/tcp                   LIMIT IN    Anywhere"
        self.assertEqual(self.exposure("", status), ["22/tcp LIMIT IN Anywhere", "22/tcp (v6) LIMIT IN Anywhere (v6)", "3306/tcp LIMIT IN Anywhere"])
        self.assertEqual(self.exposure("", status, tunnel="no"), ["3306/tcp LIMIT IN Anywhere"])
        self.assertEqual(self.exposure("", "22/tcp                     ALLOW IN    Anywhere", tunnel="no"), ["22/tcp ALLOW IN Anywhere"])

    def test_a_rule_for_one_address_is_not_public_but_one_for_any_sender_from_a_port_is(self):
        status = ("5432/tcp                   ALLOW IN    203.0.113.5\n5432/tcp                   LIMIT IN    203.0.113.0/24             # office\n"
                  "5432/tcp (v6)              ALLOW IN    2001:db8::/32\nAnywhere                   ALLOW IN    53/udp")
        self.assertEqual(self.exposure("", status), ["Anywhere ALLOW IN 53/udp"])

    def test_only_the_tunnel_port_itself_and_only_real_tunnel_rules_are_left_out(self):
        status = ("443/udp                    ALLOW IN    Anywhere\n8443/udp                   ALLOW IN    Anywhere\n"
                  "9000/tcp                   ALLOW IN    Anywhere                   # reached on wg0 only\n9001/tcp on wg0            ALLOW IN    Anywhere")
        self.assertEqual(self.exposure("", status, port=443), ["8443/udp ALLOW IN Anywhere", "9000/tcp ALLOW IN Anywhere # reached on wg0 only"])

    def stale(self, services, netdata="no"):
        script = (f'TIF=wg0; SERVICES="{services}"; NETDATA={netdata}\n' + between('  EXPECT_TP=" 22 "', '  [ -z "$STALE" ]') + '\nprintf "%s" "$STALE"')
        return self.run_bash(script).split()

    def test_tunnel_rules_that_nothing_declares_are_reported_as_stale(self):
        self.assertEqual(sorted(self.stale("")), ["19999", "5432", "9999"])
        self.assertEqual(sorted(self.stale("tcp:5432:tunnel-only")), ["19999", "9999"])
        self.assertEqual(sorted(self.stale("tcp:5432:tunnel-only", netdata="yes")), ["9999"])

    SS = "\n".join([
        'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3)) ino:1 sk:1',
        'udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* ino:2 sk:2',
        'udp UNCONN 0 0 10.0.0.1:5353 0.0.0.0:* users:(("resolver",pid=9,fd=3)) uid:995 ino:3 sk:3',
        'udp UNCONN 0 0 127.0.0.1:41000 0.0.0.0:* users:(("gameserver.x86_",pid=4,fd=4)) uid:990 ino:4 sk:4',
        'udp UNCONN 0 0 [::]:41234 [::]:* users:(("gameserver.x86_",pid=4,fd=5)) uid:990 ino:5 sk:5',
        'udp UNCONN 0 0 0.0.0.0:52345 0.0.0.0:* users:(("gameserver.x86_",pid=4,fd=6)) uid:990 ino:6 sk:6',
        'udp UNCONN 0 0 0.0.0.0:40000 0.0.0.0:* users:(("steamcmd",pid=5,fd=3)) uid:991 ino:7 sk:7',
        'udp UNCONN 0 0 0.0.0.0:40001 0.0.0.0:* users:(("steamcmd",pid=6,fd=3)) ino:8 sk:8',
        'udp UNCONN 0 0 0.0.0.0:40002 0.0.0.0:* users:(("gameserver.x86_",pid=4,fd=7),("nc",pid=7,fd=3)) uid:990 ino:9 sk:9',
        'tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("gameserver.x86_",pid=4,fd=8)) uid:990 ino:10 sk:10',
    ])

    GAME = "\n".join([
        'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3)) ino:1 sk:1',
        'udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* ino:2 sk:2',
        'udp UNCONN 0 0 [::]:2456 [::]:* users:(("gameserver.x86_",pid=4,fd=4)) uid:990 ino:3 sk:3',
        'udp UNCONN 0 0 0.0.0.0:2457 0.0.0.0:* users:(("gameserver.x86_",pid=4,fd=5)) uid:990 ino:4 sk:4',
        'udp UNCONN 0 0 0.0.0.0:40887 0.0.0.0:* users:(("gameserver.x86_",pid=4,fd=6)) uid:990 ino:5 sk:5',
    ])

    def listener_check(self, programs="", services="", ss=None, extra=""):
        """The whole listener section of the real script, with a fake ss (the fixture) and a fake id (game is 990, other is 991, root is 0).
        Returns (the public listeners it found, its PASS or FAIL line)."""
        fakes = ("ss() { cat <<'SSEOF'\n" + (self.SS if ss is None else ss) + "\nSSEOF\n}\n"
                 'id() { case "$2" in game) echo 990 ;; other) echo 991 ;; root) echo 0 ;; *) return 1 ;; esac; }\n'
                 'ok() { echo "PASS $1"; }\nbad() { echo "FAIL $1 ($2)"; }\n')
        script = (fakes + f'TPFX="10.0.0."; TUNNEL=yes; WGPORT=51820; SERVICES="{services}"; VERIFY_UDP_PROGRAMS="{programs}"; VERIFY_EXTRA_LISTENERS="{extra}"\n'
                  + between('echo "== Listeners"', 'echo "== WireGuard"') + '\necho "PUBL $PUBL"')
        lines = self.run_bash(script).splitlines()
        found = next(line for line in lines if line.startswith("PUBL")).split()[1:]
        result = next(line for line in lines if line.startswith(("PASS", "FAIL")))
        return found, result

    def test_a_declared_programs_own_udp_sockets_are_expected_and_nothing_else(self):
        everything = ["tcp:22", "tcp:8080", "udp:40000", "udp:40001", "udp:40002", "udp:41234", "udp:51820", "udp:52345"]
        self.assertEqual(self.listener_check()[0], everything)
        # Only the game account's sockets of the declared name, held by it alone; TCP, another account, root and a shared socket stay reported.
        found, result = self.listener_check("gameserver.x86_64:game steamcmd:game")
        self.assertEqual(found, ["tcp:22", "tcp:8080", "udp:40000", "udp:40001", "udp:40002", "udp:51820"])
        self.assertTrue(result.startswith("FAIL") and "tcp:8080 udp:40000 udp:40001 udp:40002;" in result, result)
        self.assertEqual(self.listener_check("steamcmd:other")[0], [item for item in everything if item != "udp:40000"])
        self.assertEqual(self.listener_check("steamcmd:root gameserver.x86_64:nobody")[0], everything)

    def test_a_process_name_cannot_borrow_the_account_of_a_declared_program(self):
        # A root process whose own name holds a quote and a uid: the socket is root's, and the second holder cannot be read as one.
        line = 'udp UNCONN 0 0 0.0.0.0:40003 0.0.0.0:* users:(("gameserver.x86_",pid=4,fd=9),("a"uid:990",pid=8,fd=3)) ino:11 sk:11'
        self.assertIn("udp:40003", self.listener_check("gameserver.x86_64:game", ss=self.SS + "\n" + line)[0])
        line = line.replace(")) ino", ")) uid:990 ino")  # even when the socket really is the program's own, a holder that cannot be read is reported
        self.assertIn("udp:40003", self.listener_check("gameserver.x86_64:game", ss=self.SS + "\n" + line)[0])

    def test_an_ipv4_address_on_a_dual_stack_socket_is_that_address(self):
        lines = [f'tcp LISTEN 0 50 [::ffff:{address}]:{port} *:* users:(("java",pid=9,fd=9)) uid:990 ino:12 sk:12'
                 for address, port in (("127.0.0.1", 25575), ("10.0.0.1", 25565), ("203.0.113.5", 25566), ("10.0.10.1", 25567))]  # privacy:allow a made-up private address just outside the test tunnel
        self.assertEqual([item for item in self.listener_check(ss="\n".join(lines))[0]], ["tcp:25566", "tcp:25567"])

    def test_a_program_holding_its_declared_ports_and_a_random_one_passes(self):
        # The case found on a real host: the declared ports were hidden by the program rule and then counted as missing.
        found, result = self.listener_check("gameserver.x86_64:game", "udp:2456:public udp:2457:public", ss=self.GAME)
        self.assertEqual(found, ["tcp:22", "udp:2456", "udp:2457", "udp:51820"])
        self.assertEqual(result, "PASS only expected public listeners")

    def test_a_declared_public_service_that_is_stopped_does_not_fail(self):
        stopped = "\n".join(self.GAME.splitlines()[:2])
        self.assertEqual(self.listener_check("gameserver.x86_64:game", "udp:2456:public udp:2457:public", ss=stopped)[1], "PASS only expected public listeners")

    def test_an_undeclared_public_listener_or_a_missing_ssh_still_fails(self):
        self.assertIn("not allowed: udp:2456 udp:2457 udp:40887;", self.listener_check(ss=self.GAME)[1])
        no_ssh = "\n".join(self.GAME.splitlines()[1:])
        self.assertIn("not listening: tcp:22)", self.listener_check("gameserver.x86_64:game", "udp:2456:public udp:2457:public", ss=no_ssh)[1])
        self.assertEqual(self.listener_check(ss=self.GAME, extra="udp:2456 udp:2457 udp:40887")[1], "PASS only expected public listeners")

    def test_every_branch_of_the_script_that_depends_on_a_feature_has_a_skip_message(self):
        text = read_text(SCRIPT)
        for message in ("agent account not enabled", "WireGuard is not managed", "encrypted DNS not expected", "Discord webhooks are not configured yet",
                        "the heartbeat URL is not configured yet", "provided another way", "monitoring not expected", "Netdata not expected",
                        "no ssh client on this host"):
            self.assertIn(message, text)

    def test_the_cutover_and_the_administrator_checks_exist(self):
        text = read_text(SCRIPT)
        for check in ("access cutover confirmed", "admin has a password for sudo", "admin key is a valid public key", "ufw filters IPv6",
                      "no stale tunnel rules", "sysstat-collect.timer active", "no unexpected public allow rules"):
            self.assertIn(check, text)


if __name__ == "__main__":
    unittest.main()
