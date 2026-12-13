#!/bin/bash
# End-to-end test: applies the shipped baseline playbook to THIS machine and checks what really happens on it (sshd, UFW, systemd, the access tool).
#
# It hardens the machine it runs on: SSH password login is switched off, the firewall is enabled, an account is created. It is meant for a throwaway
# machine: a GitHub-hosted runner (see .github/workflows/converge.yml) or a disposable container or VM. It refuses to run anywhere else unless
# SECURE_VPS_E2E_DESTROY_THIS_MACHINE=yes is set AND the machine is a CI runner or a container.
#
# Needs root, a systemd host with an OpenSSH server, ufw and wireguard-tools. Settings, all from the environment:
#   E2E_ANSIBLE_BIN         directory that holds ansible-playbook (default: the PATH)
#   E2E_COLLECTIONS_PATH    where the collection is installed (default: the ansible default)
#   E2E_PLAYBOOK            what to apply (default: luunavr.secure_vps.baseline)
#   E2E_PLAYBOOK_DIR        a directory that has no "collections" folder next to it, for the playbook file (default: a new temporary directory)
#   E2E_TUNNEL_SUBNET       the tunnel network, a private /24 that exists only on this machine (default: see below)
#   E2E_OUT                 where the logs go (default: /tmp/secure-vps-e2e)
set -u

if [ "${SECURE_VPS_E2E_DESTROY_THIS_MACHINE:-}" != yes ]; then
  echo "refusing to run: this test hardens the machine it runs on. Set SECURE_VPS_E2E_DESTROY_THIS_MACHINE=yes on a throwaway machine." >&2
  exit 2
fi
if [ "${GITHUB_ACTIONS:-}" != true ] && [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ]; then
  echo "refusing to run: this is neither a CI runner nor a container." >&2
  exit 2
fi
[ "$(id -u)" -eq 0 ] || { echo "run it as root" >&2; exit 2; }

OUT=${E2E_OUT:-/tmp/secure-vps-e2e}
SUBNET=${E2E_TUNNEL_SUBNET:-10.9.0.0/24}  # privacy:allow a private test network that exists only on the throwaway machine
PLAYBOOK=${E2E_PLAYBOOK:-luunavr.secure_vps.baseline}
ADMIN=ciadmin
TUNNEL_SOURCE=${SUBNET%.*}.77  # an address inside the tunnel network, put on the loopback interface so a real SSH session can come "through the tunnel"
TOOL=/usr/local/sbin/secure-vps-access
STATE=/var/lib/secure-vps
[ -n "${E2E_ANSIBLE_BIN:-}" ] && export PATH="$E2E_ANSIBLE_BIN:$PATH"
[ -n "${E2E_COLLECTIONS_PATH:-}" ] && export ANSIBLE_COLLECTIONS_PATH="$E2E_COLLECTIONS_PATH"
export ANSIBLE_NOCOLOR=1 ANSIBLE_FORCE_COLOR=0 DEBIAN_FRONTEND=noninteractive

rm -rf "$OUT"; mkdir -p "$OUT"
WORK=$(mktemp -d)  # holds the playbook and the keys; a "collections" folder next to a playbook would be searched first, so it has none
failures=0
step() { printf '\n== %s\n' "$*"; }
pass() { printf '   ok    %s\n' "$*"; }
fail() { printf '   FAIL  %s\n' "$*"; failures=$((failures + 1)); }
expect_ok() { # description, command...
  local what=$1; shift
  if "$@" > "$OUT/last.out" 2>&1; then pass "$what"; else fail "$what"; sed 's/^/         | /' "$OUT/last.out" | tail -n 12; fi
  grep '^   run ' "$OUT/last.out" || true
}
expect_fail() { # description, command...
  local what=$1; shift
  if "$@" > "$OUT/last.out" 2>&1; then fail "$what"; sed 's/^/         | /' "$OUT/last.out" | tail -n 12; else pass "$what"; fi
}
status() { "$TOOL" status 2>&1; }
# The preflight role refuses a host where another interface already has an address inside the tunnel network, so the address a "tunnel" session comes from
# exists only while that session runs.
via_tunnel() {
  local rc
  ip addr add "$TUNNEL_SOURCE/32" dev lo
  "$@"; rc=$?
  ip addr del "$TUNNEL_SOURCE/32" dev lo
  return $rc
}

step "Prepare the machine"
apt-get update -qq > "$OUT/apt.log" 2>&1
apt-get install -y -qq --no-install-recommends openssh-server openssh-client ufw wireguard-tools expect sudo iproute2 python3 >> "$OUT/apt.log" 2>&1 \
  || { echo "could not install the prerequisites" >&2; tail -n 20 "$OUT/apt.log" >&2; exit 2; }
mkdir -p /run/sshd  # the preflight role creates it too; this only keeps the helper commands below working before the first run
ssh-keygen -q -t ed25519 -N '' -f "$WORK/admin_key" -C e2e-admin
peer_key=$(wg genkey | wg pubkey)
iface=$(ip route show default | awk '{print $5; exit}')
[ -n "$iface" ] || iface=eth0
admin_password=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)
cat > "$WORK/vars.yml" <<EOF
secure_vps_admin_user: $ADMIN
accounts_admin_pubkey: "$(cat "$WORK/admin_key.pub")"
accounts_key_from: "$TUNNEL_SOURCE"
secure_vps_tunnel_subnet: $SUBNET
secure_vps_primary_iface: $iface
secure_vps_no_log: false
wireguard_bootstrap_peers:
  - name: e2e peer
    public_key: "$peer_key"
    address: ${SUBNET%.*}.2/32
EOF
mkdir -p "$WORK/play"
cat > "$WORK/play/run.yml" <<EOF
- ansible.builtin.import_playbook: $PLAYBOOK
EOF
apply() { # label
  timeout -k 10 900 ansible-playbook -i localhost, -c local "$WORK/play/run.yml" -e "@$WORK/vars.yml" > "$OUT/run-$1.log" 2>&1
  local rc=$?
  recap=$(grep -E '^localhost +:' "$OUT/run-$1.log" | sed 's/  */ /g')
  printf '   run %s: exit %s, %s\n' "$1" "$rc" "${recap:-no recap}"
  return $rc
}
changed_of() { grep -E '^localhost +:' "$OUT/run-$1.log" | sed -n 's/.*changed=\([0-9]*\).*/\1/p'; }
ssh_as_admin() { # extra ssh options..., then the remote command
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -i "$WORK/admin_key" "$@"
}

step "First run of $PLAYBOOK"
expect_ok "the playbook applies" apply first

step "The access cutover is pending and armed"
st=$(status)
case "$st" in *"access cutover: pending"*) pass "cutover pending";; *) fail "cutover pending ($st)";; esac
case "$st" in *"rollback: armed"*) pass "rollback armed";; *) fail "rollback armed ($st)";; esac
expect_ok "the rollback timer is active" systemctl is-active --quiet secure-vps-access-rollback.timer

step "SSH is hardened and the administrator can still get in"
sshd_t=$(sshd -T 2>/dev/null)
for want in "passwordauthentication no" "permitrootlogin no" "authenticationmethods publickey"; do
  case "$sshd_t" in *"$want"*) pass "sshd: $want";; *) fail "sshd: $want";; esac
done
systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null || true
sleep 2
expect_ok "key login works before the confirmation" ssh_as_admin "$ADMIN@127.0.0.1" true
expect_fail "password login is refused" ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no "$ADMIN@127.0.0.1" true

step "Before the confirmation the administrator has no password and only a narrow sudo rule"
case "$(passwd -S "$ADMIN" | cut -d' ' -f2)" in P) fail "the administrator has no password yet";; *) pass "the administrator has no password yet";; esac
expect_ok "the bootstrap sudo rule is in place" test -f /etc/sudoers.d/secure-vps-bootstrap
expect_fail "other commands still need a password" ssh_as_admin "$ADMIN@127.0.0.1" sudo -n true
expect_ok "status works without a password" ssh_as_admin "$ADMIN@127.0.0.1" sudo -n "$TOOL" status
status_shows_wireguard_key() { ssh_as_admin "$ADMIN@127.0.0.1" sudo -n "$TOOL" status | grep -qE '^server WireGuard public key: [A-Za-z0-9+/]{43}=$'; }
expect_ok "status shows the server's WireGuard public key" status_shows_wireguard_key

step "The firewall"
expect_ok "ufw is active" sh -c 'ufw status | grep -q "^Status: active"'
expect_ok "the tunnel port and the SSH rule are in place" sh -c "ufw show added | grep -q 'secure-vps: wireguard' && ufw show added | grep -q 'secure-vps: ssh via tunnel'"
expect_ok "no rule without the ownership mark opens SSH to everyone" sh -c "! ufw status | grep -E '^22(/tcp)?( .v6.)? +(ALLOW|LIMIT)' | grep -v 'secure-vps'"

step "A second run changes nothing"
expect_ok "the playbook applies again" apply second
if [ "$(changed_of second)" = 0 ]; then pass "nothing changed"; else fail "the second run changed $(changed_of second) task(s)"; fi

step "Confirming from outside the tunnel network is refused"
cat > "$WORK/confirm.exp" <<'EOX'
set timeout 60
set source [lindex $argv 0]
set key [lindex $argv 1]
set admin [lindex $argv 2]
set password [lindex $argv 3]
set tool [lindex $argv 4]
if {$source eq "-"} { set bind "" } else { set bind "-b $source" }
eval spawn ssh -tt -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes $bind -i $key $admin@127.0.0.1 "sudo $tool confirm"
expect {
  -re "(New|Retype new) password:" { send "$password\r"; exp_continue }
  -re "password for $admin" { send "$password\r"; exp_continue }
  eof
}
catch wait result
exit [lindex $result 3]
EOX
expect_fail "confirm from 127.0.0.1 is refused" expect "$WORK/confirm.exp" - "$WORK/admin_key" "$ADMIN" "$admin_password" "$TOOL"
case "$(status)" in *"access cutover: pending"*) pass "still pending";; *) fail "still pending";; esac

step "The automatic rollback"
echo $(( $(date +%s) - 60 )) > "$STATE/rollback/deadline"
expect_ok "the rollback unit runs" systemctl start secure-vps-access-rollback.service
case "$(status)" in *"rollback: not armed"*) pass "rollback done, not armed";; *) fail "rollback done, not armed";; esac
expect_ok "sshd accepts its configuration" sshd -t
expect_ok "the next run applies the hardening again" apply after_rollback
case "$(status)" in *"rollback: armed"*) pass "armed again";; *) fail "armed again";; esac
expect_ok "key login works" ssh_as_admin "$ADMIN@127.0.0.1" true

step "Confirming from a session that comes through the tunnel network"
expect_ok "confirm succeeds" via_tunnel expect "$WORK/confirm.exp" "$TUNNEL_SOURCE" "$WORK/admin_key" "$ADMIN" "$admin_password" "$TOOL"
st=$(status)
case "$st" in *"access cutover: confirmed"*) pass "confirmed";; *) fail "confirmed ($st)";; esac
case "$st" in *"rollback: not armed"*) pass "rollback cancelled";; *) fail "rollback cancelled ($st)";; esac
case "$st" in *"temporary public SSH rule: absent"*) pass "temporary SSH rule removed";; *) fail "temporary SSH rule removed ($st)";; esac
expect_fail "the timer is no longer active" systemctl is-active --quiet secure-vps-access-rollback.timer
case "$(passwd -S "$ADMIN" | cut -d' ' -f2)" in P) pass "confirm set the administrator password";; *) fail "confirm set the administrator password";; esac
expect_fail "the bootstrap sudo rule is gone" test -e /etc/sudoers.d/secure-vps-bootstrap
expect_fail "sudo without a password no longer works" via_tunnel ssh_as_admin -b "$TUNNEL_SOURCE" "$ADMIN@127.0.0.1" sudo -n "$TOOL" status

step "After the confirmation the key only works from the tunnel address"
expect_ok "key login from the tunnel address works" via_tunnel ssh_as_admin -b "$TUNNEL_SOURCE" "$ADMIN@127.0.0.1" true
expect_fail "key login from anywhere else is refused" ssh_as_admin "$ADMIN@127.0.0.1" true

step "Runs after the confirmation"
expect_ok "the playbook applies" apply after_confirm
expect_ok "the playbook applies again" apply after_confirm_2
if [ "$(changed_of after_confirm_2)" = 0 ]; then pass "nothing changed"; else fail "the last run changed $(changed_of after_confirm_2) task(s)"; fi
case "$(status)" in *"access cutover: confirmed"*) pass "still confirmed";; *) fail "still confirmed";; esac

step "Result"
if [ "$failures" -eq 0 ]; then echo "all checks passed"; else echo "$failures check(s) failed; logs are in $OUT"; fi
rm -rf "$WORK"
[ "$failures" -eq 0 ]
