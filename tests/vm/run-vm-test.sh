#!/usr/bin/env sh
# VM-level test of the baseline. Run as root on a THROWAWAY virtual machine (never on a server you care about): it changes how the machine accepts logins.
# Keep the hypervisor console open. The checks read the effective configuration directly, independently of the verifier.
#
#   run-vm-test.sh apply  VARS_FILE   apply baseline and monitoring, apply again (must change nothing), run the verifier
#   run-vm-test.sh check  [VARS_FILE] check SSH, firewall, WireGuard, systemd and the verifier (run it again after a reboot)
#
# Optional environment: SECURE_VPS_COLLECTIONS (collections path, default ./collections), TUNNEL_IFACE (wg0), WG_PORT (51820), SSH_GROUP (ssh-users).
set -eu

mode=${1:-}
vars=${2:-}
collections=${SECURE_VPS_COLLECTIONS:-./collections}
iface=${TUNNEL_IFACE:-wg0}
port=${WG_PORT:-51820}
group=${SSH_GROUP:-ssh-users}
failures=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }
expect() { # description command...
  desc=$1
  shift
  if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}

[ "$(id -u)" -eq 0 ] || { echo "run as root on a disposable VM" >&2; exit 2; }

play() {
  ANSIBLE_COLLECTIONS_PATH=$collections ansible-playbook -i 'localhost,' -c local "luunavr.secure_vps.$1" -e "@$vars"
}

apply() {
  [ -f "$vars" ] || { echo "usage: $0 apply VARS_FILE" >&2; exit 2; }
  play baseline
  play monitoring
  echo "== second run: nothing may change"
  for name in baseline monitoring; do
    out=$(play "$name")
    printf '%s\n' "$out" | grep -E 'changed=0 .*failed=0' >/dev/null && pass "$name is idempotent" || { printf '%s\n' "$out" | tail -n 5; fail "$name is idempotent"; }
  done
  play verify
}

check() {
  echo "== ssh"
  sshd_t=$(sshd -T 2>/dev/null)
  has() { printf '%s\n' "$sshd_t" | grep -qix "$1"; }
  has 'passwordauthentication no' && pass "password login is off" || fail "password login is off"
  has 'permitrootlogin no' && pass "root login is off" || fail "root login is off"
  has 'authenticationmethods publickey' && pass "only keys are accepted" || fail "only keys are accepted"
  has "allowgroups $group" && pass "logins are limited to the group" || fail "logins are limited to the group"
  first=$(ls /etc/ssh/sshd_config.d/*.conf | head -n 1)
  case $first in */00-*) pass "the hardening drop-in is read first" ;; *) fail "the hardening drop-in is read first" ;; esac

  echo "== firewall"
  ufw_out=$(ufw status verbose 2>&1)
  printf '%s\n' "$ufw_out" | grep -q '^Status: active' && pass "ufw is active" || fail "ufw is active"
  printf '%s\n' "$ufw_out" | grep -q 'deny (incoming)' && pass "incoming traffic is denied by default" || fail "incoming traffic is denied by default"
  printf '%s\n' "$ufw_out" | grep -q "$port/udp" && pass "the tunnel port is allowed" || fail "the tunnel port is allowed"
  if printf '%s\n' "$ufw_out" | grep -E '^22(/tcp)? +ALLOW IN +Anywhere( |$)' >/dev/null; then fail "ssh is not open to the whole internet"; else pass "ssh is not open to the whole internet"; fi

  echo "== wireguard"
  expect "the tunnel interface is up" ip link show "$iface"
  wg show "$iface" listen-port 2>/dev/null | grep -qx "$port" && pass "wireguard listens on the configured port" || fail "wireguard listens on the configured port"
  [ "$(stat -c %a "/etc/wireguard/$iface.conf" 2>/dev/null)" = "600" ] && pass "the tunnel configuration is private" || fail "the tunnel configuration is private"

  echo "== systemd"
  for unit in vpsmon-security.service vpsmon-digest.timer vpsmon-heartbeat.timer auditd.service fail2ban.service "wg-quick@$iface.service"; do
    expect "$unit is active" systemctl is-active --quiet "$unit"
  done
  failed=$(systemctl --failed --no-legend | wc -l)
  [ "$failed" -eq 0 ] && pass "no unit is in a failed state" || fail "no unit is in a failed state"

  echo "== verifier"
  if [ -x /usr/local/lib/secure-vps/verify-baseline.sh ]; then expect "the verifier passes" /usr/local/lib/secure-vps/verify-baseline.sh; else fail "the verifier is installed"; fi

  [ "$failures" -eq 0 ] || { echo "$failures check(s) failed" >&2; exit 1; }
  echo "all checks passed"
}

case $mode in
  apply) apply; check; echo "now reboot the machine and run: $0 check" ;;
  check) check ;;
  *) echo "usage: $0 apply VARS_FILE | check" >&2; exit 2 ;;
esac
