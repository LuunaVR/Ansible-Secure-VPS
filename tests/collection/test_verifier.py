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

    def exposure(self, services):
        script = f'WGPORT=51820; TIF=wg0; SERVICES="{services}"\n' + between("PUB=$(", '[ -z "$PUB" ]') + '\nprintf "%s" "$PUB"'
        return [" ".join(line.split()) for line in self.run_bash(script).splitlines()]

    def test_a_declared_public_service_is_expected_and_everything_else_public_is_still_reported(self):
        self.assertEqual(self.exposure(""), ["443/tcp ALLOW IN Anywhere", "443/tcp (v6) ALLOW IN Anywhere (v6)", "80/tcp on eth0 ALLOW IN Anywhere", "8080/tcp ALLOW IN Anywhere"])
        self.assertEqual(self.exposure("tcp:443:public"), ["80/tcp on eth0 ALLOW IN Anywhere", "8080/tcp ALLOW IN Anywhere"])

    def test_a_tunnel_only_declaration_does_not_excuse_a_public_rule(self):
        self.assertIn("443/tcp ALLOW IN Anywhere", self.exposure("tcp:443:tunnel-only"))

    def test_a_declared_port_on_another_protocol_is_not_excused(self):
        self.assertIn("443/tcp ALLOW IN Anywhere", self.exposure("udp:443:public"))

    def stale(self, services, netdata="no"):
        script = (f'TIF=wg0; SERVICES="{services}"; NETDATA={netdata}\n' + between('  EXPECT_TP=" 22 "', '  [ -z "$STALE" ]') + '\nprintf "%s" "$STALE"')
        return self.run_bash(script).split()

    def test_tunnel_rules_that_nothing_declares_are_reported_as_stale(self):
        self.assertEqual(sorted(self.stale("")), ["19999", "5432", "9999"])
        self.assertEqual(sorted(self.stale("tcp:5432:tunnel-only")), ["19999", "9999"])
        self.assertEqual(sorted(self.stale("tcp:5432:tunnel-only", netdata="yes")), ["9999"])

    def test_every_branch_of_the_script_that_depends_on_a_feature_has_a_skip_message(self):
        text = read_text(SCRIPT)
        for message in ("agent account not enabled", "WireGuard is not managed", "encrypted DNS not expected", "Discord webhooks are not configured yet",
                        "the heartbeat URL is not configured yet", "provided another way"):
            self.assertIn(message, text)

    def test_the_cutover_and_the_administrator_checks_exist(self):
        text = read_text(SCRIPT)
        for check in ("access cutover confirmed", "admin has a password for sudo", "admin key is a valid public key", "ufw filters IPv6",
                      "no stale tunnel rules", "sysstat-collect.timer active", "no unexpected public allow rules"):
            self.assertIn(check, text)


if __name__ == "__main__":
    unittest.main()
