"""The whole verification script, run the way the playbook and an administrator run it, against fake commands and a fake /etc.

Four servers are checked at once: a healthy one with everything switched on, a small healthy one without the tunnel, one where everything is wrong, and one
where every fault looks right at first sight (a rule that is commented out, a second group, a limit rule). Every check that passes on the healthy server must
fail on one of the two broken ones, so a check that can never fail is noticed, whatever the reason.

The script itself is the real one: only its absolute paths point into the fake server. Its settings come from the file the role writes, rendered here from
the role's own task."""
import os
import re
import subprocess
import sys
import tempfile
import unittest

from _helpers import ROOT, find_bash, posix, read_text, render_value, role_defaults, task_named

sys.path.insert(0, os.path.join(ROOT, "roles", "monitoring_agent", "files"))
from vpsmon import security  # noqa: E402

SCRIPT = os.path.join(ROOT, "roles", "verify_baseline", "files", "verify-baseline.sh")
BASH = find_bash()

FULL = {"accounts_agent_enabled": True, "accounts_key_from": "10.0.0.2", "secure_vps_tunnel_subnet": "10.0.0.0/24", "secure_vps_dns_dot_enabled": True,
        "secure_vps_netdata_enabled": True, "verify_baseline_expect_monitoring": True,
        "secure_vps_services": [{"id": "web", "port": 443, "exposure": "public"}, {"id": "db", "port": 5432}]}
SMALL = {"secure_vps_wireguard_manage": False, "base_packages_install": False}

# The commands the script calls, as a healthy server answers them. $FAKE is the directory of the fake server.
FAKES = r"""
cat() { local line; while IFS= read -r line; do printf '%s\n' "$line"; done < "$1"; }  # no process for each fake answer
sshd() { cat "$FAKE/sshd-T"; }
ssh() { printf '%s\n' "$@" > "$FAKE/ssh-arguments"; echo "@127.0.0.1: Permission denied (${OFFERS:-publickey})." >&2; return 255; }
timeout() { shift; "$@"; }
ufw() { cat "$FAKE/ufw"; }
ss() {
  case "$*" in
    *":68"*) ;;
    *":22"*) echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*' ;;
    *-ltunpe*) cat "$FAKE/ss" ;;
    *) while read -r proto rest; do [ "$proto" != tcp ] || echo "$rest"; done < "$FAKE/ss" ;;
  esac
}
id() {
  case "$*" in
    "-nG admin") echo "admin sudo ssh-users su-allowed" ;;
    "-nG agent") echo "agent ssh-users ${AGENT_ALSO:-}" ;;
    admin|agent) ;;
    *) return 1 ;;
  esac
}
stat() { [ -e "${!#}" ] || return 1; case "$2" in %U:%G) echo "${OWNER:-root:root}" ;; *) echo "${MODE:-600} ${OWNER:-root:root}" ;; esac; }
find() { case "$*" in "/ -xdev"*) cat "$FAKE/setuid" ;; *) [ -z "${READABLE:-}" ] || echo "$READABLE" ;; esac; }
sudo() { cat "$FAKE/sudo-l"; }
ssh-keygen() { return "${KEY_REJECTED:-0}"; }
visudo() { :; }
ip() { :; }
wg() { echo peer; }
sysctl() { case "$2" in kernel.kptr_restrict) echo 2 ;; kernel.panic) echo 10 ;; *) echo 0 ;; esac; }
systemctl() { case "$1" in is-failed) return 1 ;; esac; case " ${DOWN:-} " in *" ${!#} "*) return 3 ;; esac; }
auditctl() { for ((i = 0; i < 32; i++)); do echo rule; done; }
fail2ban-client() {
  case "$*" in
    *logtarget*) printf 'Current logging target is:\n`- %s\n' "$LOGTARGET" ;;
    *) printf 'These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n`- 10.0.0.0/24\n' ;;
  esac
}
resolvectl() { [ "$1" != status ] || printf 'Global\n  Protocols: -LLMNR -mDNS +DNSOverTLS DNSSEC=yes/supported\n'; }
apt-config() { cat "$FAKE/apt-config"; }
"""

SSHD_T = """port 22
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
authenticationmethods publickey
authorizedkeysfile {root}/etc/ssh/authorized_keys/%u
allowgroups ssh-users
allowtcpforwarding local
allowagentforwarding no
x11forwarding no
maxauthtries 3
"""
SSHD_CONFIG = """Include {root}/etc/ssh/sshd_config.d/*.conf
UsePAM yes
Match Group sftp-only   # a block that only takes things away
    ChrootDirectory /srv/%u
    ForceCommand internal-sftp
    PasswordAuthentication no
    AllowTcpForwarding no
"""
UFW_HEAD = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\n"
UFW = UFW_HEAD + """51820/udp                  ALLOW IN    Anywhere                   # secure-vps: wireguard
22/tcp on wg0              ALLOW IN    Anywhere                   # secure-vps: ssh via tunnel
19999/tcp on wg0           ALLOW IN    Anywhere                   # secure-vps: netdata via tunnel
5432/tcp on wg0            ALLOW IN    Anywhere                   # secure-vps: db via tunnel
443/tcp                    ALLOW IN    Anywhere                   # secure-vps: web
51820/udp (v6)             ALLOW IN    Anywhere (v6)              # secure-vps: wireguard
22/tcp (v6) on wg0         ALLOW IN    Anywhere (v6)              # secure-vps: ssh via tunnel
"""
SS = """udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* ino:1 sk:1
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=9,fd=3)) uid:995 ino:2 sk:2
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3)) ino:3 sk:3
tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4)) ino:4 sk:4
tcp LISTEN 0 128 10.0.0.1:19999 0.0.0.0:* users:(("netdata",pid=2,fd=4)) uid:996 ino:5 sk:5
"""
# what apt-config and fail2ban answer with the files the baseline and the monitoring playbook install
APT = 'APT::Periodic "";\n' + read_text(os.path.join(ROOT, "roles", "base_packages", "files", "52secure-vps-auto-upgrades"))
LOGTARGET = re.search(r"(?m)^logtarget *= *(\S+)", read_text(os.path.join(ROOT, "roles", "monitoring_agent", "files", "fail2ban-journal.local"))).group(1)
# one program without a password is the administrator's own choice; everything else still asks
SUDO = "User admin may run the following commands on server:\n    (ALL : ALL) ALL\n    (root) NOPASSWD: /usr/bin/backup, PASSWD: ALL\n"
KEY = "ssh-ed25519 AAAAexample"

HEALTHY = {
    "sshd-T": SSHD_T, "ufw": UFW, "ss": SS, "apt-config": APT, "sudo-l": SUDO,
    # the polkit path is the one of Ubuntu 24.04 and Debian 12
    "setuid": "/usr/bin/sudo\n/usr/bin/passwd\n/usr/lib/openssh/ssh-keysign\n/usr/lib/polkit-1/polkit-agent-helper-1\n",
    "etc/ssh/sshd_config": SSHD_CONFIG, "etc/ssh/sshd_config.d/00-hardening.conf": "PasswordAuthentication no\nAllowGroups ssh-users\n",
    "etc/ssh/authorized_keys/admin": f'from="10.0.0.2" {KEY} admin-key\n', "etc/ssh/authorized_keys/agent": f'from="10.0.0.2" {KEY} agent-key\n',
    "etc/shadow": "root:*:1::::::\nadmin:$y$j9T$example:1::::::\n",
    "etc/pam.d/su": "auth       sufficient pam_rootok.so\nauth       required   pam_wheel.so use_uid group=su-allowed\n",
    "etc/default/ufw": "IPV6=yes\n", "etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad\n",
    "etc/wireguard/wg0.conf": "[Interface]\nAddress = 10.0.0.1/24\n", "etc/vpsmon/webhooks.env": "", "etc/vpsmon/heartbeat.url": "",
    "var/lib/secure-vps/access-confirmed": "mode=tunnel\n",
}

# Everything is wrong at once.
WRONG = dict(HEALTHY, **{
    "sshd-T": "permitrootlogin yes\npasswordauthentication yes\nkbdinteractiveauthentication yes\nauthenticationmethods any\nauthorizedkeysfile .ssh/authorized_keys\n"
              "allowtcpforwarding yes\nallowagentforwarding yes\nx11forwarding yes\nmaxauthtries 6\n",
    "etc/ssh/sshd_config.d/50-provider.conf": "Match Address 192.0.2.0/24\n  PasswordAuthentication yes\n",
    "ufw": "Status: inactive\n", "ss": "tcp LISTEN 0 128 0.0.0.0:19999 0.0.0.0:* users:((\"netdata\",pid=2,fd=4)) uid:996 ino:5 sk:5\n",
    "apt-config": "", "sudo-l": "User admin may run the following commands on server:\n    (ALL : ALL) ALL\n    (ALL) NOPASSWD: ALL\n",
    "setuid": "/usr/local/bin/backdoor\n", "etc/ssh/authorized_keys/admin": None, "etc/ssh/authorized_keys/agent": None,
    "etc/shadow": "root::1::::::\nadmin:!:1::::::\n", "etc/pam.d/su": "", "etc/default/ufw": "IPV6=no\n", "etc/resolv.conf": "",
    "var/lib/secure-vps/access-confirmed": None, "var/lib/secure-vps/rollback/deadline": "1\n",
})
WRONG_FAKES = r"""
OFFERS=publickey,password OWNER=admin:admin MODE=644 READABLE=/etc/vpsmon/webhooks.env
id() { return 1; }
visudo() { return 1; }
ip() { return 1; }
wg() { :; }
sysctl() { echo 1; }
systemctl() { [ "$1" = is-failed ]; }
auditctl() { echo 'No rules'; }
fail2ban-client() { return 255; }
resolvectl() { return 1; }
"""

# Every fault below looks right at first sight. The WireGuard port of this server is 443.
HIDDEN = dict(HEALTHY, **{
    "sshd-T": SSHD_T + "allowgroups sftp-users\n",
    "etc/ssh/authorized_keys/admin": f'from="10.0.0.2" {KEY} admin-key\n{KEY} added-later\n',
    "etc/pam.d/su": "auth       sufficient pam_rootok.so\n#auth       required   pam_wheel.so use_uid group=su-allowed\n",
    "etc/resolv.conf": "nameserver 127.0.0.53\nnameserver 192.0.2.53\n",
    "sudo-l": SUDO + "    (root) NOPASSWD: /usr/local/sbin/secure-vps-access confirm, /usr/local/sbin/secure-vps-access status\n",
    "apt-config": APT.replace('Unattended-Upgrade "1"', 'Unattended-Upgrade "0"'), "var/lib/secure-vps/rollback/deadline": "1\n",
    "ufw": UFW_HEAD + """443/udp                    DENY IN     Anywhere
8443/udp                   ALLOW IN    Anywhere                   # looks like a rule on wg0 only
22/tcp (OpenSSH)           LIMIT IN    Anywhere
2222/tcp on wg0            LIMIT IN    Anywhere
""",
    "ss": SS.replace(":51820", ":443") + "tcp LISTEN 0 128 [::ffff:203.0.113.5]:8080 [::]:* users:((\"web\",pid=3,fd=4)) uid:997 ino:6 sk:6\n",  # privacy:allow the IPv6 form of a documentation address
})
HIDDEN_FAKES = "AGENT_ALSO=su-allowed KEY_REJECTED=1 LOGTARGET=/var/log/fail2ban.log DOWN='apt-daily.timer apt-daily-upgrade.timer'\n"
HIDDEN_FAILS = {
    "group allow-list", "sudo asks the admin for a password", "agent not in su-allowed", "su restricted by group", "admin key is a valid public key",
    "admin key restricted to its source", "no SSH rollback pending", "no unexpected public allow rules", "WireGuard port allowed",
    "SSH allowed on tunnel interface only", "no stale tunnel rules", "only expected public listeners", "programs use the encrypted resolver",
    "automatic updates switched on", "apt-daily.timer active", "apt-daily-upgrade.timer active", "fail2ban writes to the journal",
}

# No tunnel, no packages, no addons, and no ssh client to ask the running sshd with. The one public SSH rule is the baseline's own.
NO_TUNNEL = dict(HEALTHY, **{
    "ufw": UFW_HEAD + "22/tcp                     LIMIT IN    Anywhere                   # secure-vps: ssh rate limited\n"
                      "22/tcp (v6)                LIMIT IN    Anywhere (v6)              # secure-vps: ssh rate limited\n",
    "ss": "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3)) ino:3 sk:3\n",
})
NO_TUNNEL_FAKES = 'command() { [ "$*" != "-v ssh" ] || return 1; builtin command "$@"; }\n'


def settings_file(variables):
    """The settings file as the role writes it for these variables: its own task, rendered with its own defaults."""
    task = task_named("verify_baseline", "Verification settings")
    values = dict(role_defaults("verify_baseline"), **variables)
    values.update({name: render_value(text, values) for name, text in task["vars"].items()})
    return render_value(task["ansible.builtin.copy"]["content"], values) + "\n"


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


class Server:
    """One fake server and one run of the script on it (started at once, read later, so that several can run side by side)."""

    def __init__(self, base, name, files, variables, fakes="", redact=None):
        self.dir = os.path.join(base, name)
        root = posix(self.dir)

        def inside(text):
            return re.sub(r"/(?:etc/(?=[a-z])|var/lib/secure-vps)", lambda m: root + m.group(0), text)

        for rel, text in files.items():
            if text is not None:
                write(os.path.join(self.dir, *rel.split("/")), text.replace("{root}", root))
        write(os.path.join(self.dir, "var", "lib", "secure-vps", "verify.env"), inside(settings_file(variables)))
        write(os.path.join(self.dir, "verify.sh"), inside(read_text(SCRIPT)))
        write(os.path.join(self.dir, "fakes.sh"), f"FAKE='{root}' LOGTARGET='{LOGTARGET}'\n" + FAKES + fakes)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VERIFY_")}
        env["BASH_ENV"] = os.path.join(self.dir, "fakes.sh").replace("\\", "/")
        if redact:
            env["VERIFY_REDACT"] = redact
        self.process = subprocess.Popen([BASH, os.path.join(self.dir, "verify.sh").replace("\\", "/")], env=env, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def read(self):
        self.out, self.err = self.process.communicate(timeout=300)
        self.lines = self.out.splitlines()

    def names(self, kind):
        return {re.sub(r"  \(.*", "", line[6:]) for line in self.lines if line.startswith(kind + "  ")}


@unittest.skipUnless(BASH, "bash is not available")
class WholeScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.healthy = Server(cls.tmp.name, "healthy", HEALTHY, FULL)
        cls.wrong = Server(cls.tmp.name, "wrong", WRONG, FULL, WRONG_FAKES)
        cls.hidden = Server(cls.tmp.name, "hidden", HIDDEN, dict(FULL, secure_vps_wireguard_port=443), HIDDEN_FAKES, redact="yes")
        cls.small = Server(cls.tmp.name, "small", NO_TUNNEL, SMALL, NO_TUNNEL_FAKES)
        for server in (cls.healthy, cls.wrong, cls.hidden, cls.small):
            server.read()

    def assertResult(self, server, code):
        """The exit code, and a last line that counts what was printed."""
        count = {kind: sum(line.startswith(kind + "  ") for line in server.lines) for kind in ("PASS", "FAIL", "SKIP")}
        self.assertEqual(server.lines[-1], f"RESULT: {count['PASS']} passed, {count['FAIL']} failed, {count['SKIP']} skipped", server.err)
        self.assertEqual(server.process.returncode, code, server.out)

    def test_a_healthy_server_has_no_failure(self):
        self.assertEqual(self.healthy.names("FAIL"), set(), self.healthy.out)
        self.assertResult(self.healthy, 0)
        self.assertEqual(self.healthy.names("SKIP"), set())
        self.assertGreaterEqual(len(self.healthy.names("PASS")), 70)

    def test_a_server_without_the_tunnel_and_the_addons_has_no_failure_and_says_what_was_skipped(self):
        self.assertEqual(self.small.names("FAIL"), set(), self.small.out)
        self.assertResult(self.small, 0)
        skipped = " / ".join(sorted(self.small.names("SKIP")))
        for part in ("running sshd", "agent account", "WireGuard", "encrypted DNS", "fail2ban", "monitoring", "Netdata"):
            self.assertIn(part, skipped)
        self.assertEqual(len(self.small.names("SKIP")), 7, skipped)

    def test_a_broken_server_fails_with_an_exit_code(self):
        self.assertResult(self.wrong, 1)
        self.assertResult(self.hidden, 1)

    def test_every_check_can_fail(self):
        never = self.healthy.names("PASS") - self.wrong.names("FAIL") - self.hidden.names("FAIL")
        self.assertEqual(never, set(), "these checks pass on a server where the thing they name is broken")

    def test_faults_that_look_right_at_first_sight_are_found_and_nothing_else_fails(self):
        self.assertEqual(self.hidden.names("FAIL"), HIDDEN_FAILS)

    def test_the_playbook_withholds_values_but_shows_advice(self):
        text = "\n".join(line for line in self.hidden.lines if line.startswith("FAIL"))
        self.assertIn("(details withheld)", text)
        self.assertIn("sudo secure-vps-access confirm", text)
        for value in ("sftp-users", "8443", "8080", "2222", "192.0.2.53", "203.0.113"):
            self.assertNotIn(value, text)

    def test_asking_the_running_sshd_raises_no_alert(self):
        # What sshd writes for the name the script gives, three times over: the watcher counts aborted connections. A name nobody has is "invalid".
        arguments = read_text(os.path.join(self.healthy.dir, "ssh-arguments")).split("\n")
        user = arguments[arguments.index("-l") + 1]
        source = "127.0.0.1 port 40000"
        known = user in ("admin", "agent")
        lines = ([] if known else [f"Invalid user {user} from {source}", f"Failed none for invalid user {user} from {source} ssh2"])
        lines.append(f"Connection closed by {'authenticating' if known else 'invalid'} user {user} {source} [preauth]")
        config, window = dict(security.load_config(os.devnull), admin_users=["admin"], agent_users=["agent"]), {}
        self.assertEqual([event for line in lines * 3 for event in security.classify_ssh(line, config, window)], [])


@unittest.skipUnless(BASH, "bash is not available")
class SettingsFileTests(unittest.TestCase):
    def test_the_file_is_read_as_text_and_the_environment_wins(self):
        script = read_text(SCRIPT)
        block = script[script.index("if [ -r /var/lib/secure-vps/verify.env ]"):script.index('ADMIN="${VERIFY_ADMIN_USER')]
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "verify.env")
            write(path, "# a comment\nVERIFY_ADMIN_USER=file\nVERIFY_SSH_GROUP=file\nPATH=/nowhere\nVERIFY_KEY_FROM=$(echo run),a=b=\nexport VERIFY_SU_GROUP=x\nVERIFY_WG_PORT=443")
            program = block.replace("/var/lib/secure-vps/verify.env", posix(path)) + (
                '\nprintf "%s|" "$VERIFY_ADMIN_USER" "$VERIFY_SSH_GROUP" "$VERIFY_KEY_FROM" "${VERIFY_SU_GROUP-unset}" "$VERIFY_WG_PORT"; [ "$PATH" != /nowhere ]')
            env = {k: v for k, v in os.environ.items() if not k.startswith("VERIFY_")}
            done = subprocess.run([BASH, "-c", program], env=dict(env, VERIFY_SSH_GROUP="environment"), capture_output=True, text=True, timeout=60)
        self.assertEqual(done.stdout, "file|environment|$(echo run),a=b=|unset|443|", done.stderr)
        self.assertEqual(done.returncode, 0)

    def test_the_play_shows_the_skipped_checks(self):
        message = task_named("verify_baseline", "Verification result")["ansible.builtin.debug"]["msg"]
        pattern = re.search(r"select\('match', '([^']+)'\)", message).group(1)
        lines = ["== DNS", "PASS  a", "FAIL  b", "SKIP  c", "RESULT: 1 passed, 1 failed, 1 skipped"]
        self.assertEqual([line for line in lines if re.match(pattern, line)], lines[2:])


if __name__ == "__main__":
    unittest.main()
