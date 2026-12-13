#!/usr/bin/env sh
# VM-level test of the baseline. Run as root on a THROWAWAY virtual machine (never on a server you care about): it changes how the machine accepts logins.
# Keep the hypervisor console open. The checks read the effective configuration directly, independently of the verifier.
#
#   run-vm-test.sh apply    VARS_FILE   apply baseline and monitoring, apply again (must change nothing), check that the access cutover is pending
#   run-vm-test.sh rollback VARS_FILE   (after apply, before confirming) let the deadline pass, check the automatic rollback, apply again and check it re-arms
#   run-vm-test.sh check    [VARS_FILE] after "sudo secure-vps-access confirm" from a new SSH session: check the cutover, SSH, firewall, WireGuard, systemd
#                                       and the verifier (run it again after a reboot)
#
# The order on a fresh snapshot: apply, rollback, (apply again), confirm from a new session, check, reboot, check.
# Optional environment: SECURE_VPS_COLLECTIONS (collections path, default ./collections), TUNNEL_IFACE (wg0), WG_PORT (51820), SSH_GROUP (ssh-users),
# SECURE_VPS_STATE_DIR (/var/lib/secure-vps).
set -eu

mode=${1:-}
vars=${2:-}
collections=${SECURE_VPS_COLLECTIONS:-./collections}
iface=${TUNNEL_IFACE:-wg0}
port=${WG_PORT:-51820}
group=${SSH_GROUP:-ssh-users}
state=${SECURE_VPS_STATE_DIR:-/var/lib/secure-vps}
tool=/usr/local/sbin/secure-vps-access
dropin=/etc/ssh/sshd_config.d/00-hardening.conf
failures=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }
expect() { # description command...
  desc=$1
  shift
  if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}

[ "$(id -u)" -eq 0 ] || { echo "run as root on a disposable VM" >&2; exit 2; }

play() { # playbook [extra ansible-playbook arguments]
  name=$1
  shift
  ANSIBLE_COLLECTIONS_PATH=$collections ansible-playbook -i 'localhost,' -c local "luunavr.secure_vps.$name" -e "@$vars" "$@"
}

cutover_status() { "$tool" status 2>&1 || true; }

# While the cutover is unconfirmed the hardening reverts by itself unless a confirmation arrives; the baseline must never treat that as confirmed.
cutover_pending() { # label
  echo "== cutover, still unconfirmed ($1)"
  st=$(cutover_status)
  printf '%s\n' "$st" | grep -q '^access cutover: pending' && pass "the cutover is pending" || fail "the cutover is pending"
  printf '%s\n' "$st" | grep -q '^rollback: armed' && pass "the automatic rollback is armed" || fail "the automatic rollback is armed"
  expect "the rollback timer is active" systemctl is-active --quiet secure-vps-access-rollback.timer
}

apply() {
  [ -f "$vars" ] || { echo "usage: $0 apply VARS_FILE" >&2; exit 2; }
  play baseline
  play monitoring
  cutover_pending "after the first run"
  echo "== second run: nothing may change"
  for name in baseline monitoring; do
    out=$(play "$name")
    printf '%s\n' "$out" | grep -E 'changed=0 .*failed=0' >/dev/null && pass "$name is idempotent" || { printf '%s\n' "$out" | tail -n 5; fail "$name is idempotent"; }
  done
  cutover_pending "after the second run"
  echo "== verifier (the cutover check is expected to say pending until you confirm)"
  play verify -e verify_baseline_fail_on_failure=false
  [ "$failures" -eq 0 ] || { echo "$failures check(s) failed" >&2; exit 1; }
  echo "applied. Next: run '$0 rollback VARS_FILE' to test the automatic rollback, or confirm from a NEW SSH session as the administrator (sudo secure-vps-access confirm) and run '$0 check'"
}

# Lets the confirmation deadline pass and checks what the rollback does, then applies again and checks that the cutover arms again.
rollback() {
  [ -f "$vars" ] || { echo "usage: $0 rollback VARS_FILE" >&2; exit 2; }
  cutover_status | grep -q '^rollback: armed' || { echo "the rollback is not armed: run '$0 apply VARS_FILE' on a fresh snapshot first (and do not confirm)" >&2; exit 2; }
  before_rule=$(cutover_status | grep '^temporary public SSH rule:' || true)
  echo "== automatic rollback"
  echo $(( $(date +%s) - 60 )) > "$state/rollback/deadline"
  systemctl start secure-vps-access-rollback.service && pass "the rollback unit ran" || fail "the rollback unit ran"
  st=$(cutover_status)
  printf '%s\n' "$st" | grep -q '^rollback: not armed' && pass "the rollback is no longer armed" || fail "the rollback is no longer armed"
  printf '%s\n' "$st" | grep -q '^access cutover: pending' && pass "the cutover is still unconfirmed" || fail "the cutover is still unconfirmed"
  [ "$(cutover_status | grep '^temporary public SSH rule:' || true)" = "$before_rule" ] && pass "the firewall was not touched" || fail "the firewall was not touched"
  if [ -e "$dropin" ]; then
    cmp -s "$dropin" "$state/rollback/00-hardening.conf.prev" && pass "the previous SSH configuration is back" || fail "the previous SSH configuration is back"
  else
    [ -e "$state/rollback/00-hardening.conf.absent" ] && pass "the hardening drop-in is gone, as before the baseline" || fail "the hardening drop-in is gone, as before the baseline"
  fi
  expect "sshd accepts the restored configuration" sshd -t
  expect "the rollback timer is stopped" sh -c '! systemctl is-active --quiet secure-vps-access-rollback.timer'
  echo "== applying again after a rollback"
  play baseline
  cutover_pending "after applying again"
  [ "$failures" -eq 0 ] || { echo "$failures check(s) failed" >&2; exit 1; }
  echo "rollback checks passed"
}

check() {
  echo "== cutover, confirmed"
  st=$(cutover_status)
  printf '%s\n' "$st" | grep -q '^access cutover: confirmed' && pass "the cutover is confirmed" || fail "the cutover is confirmed (run sudo secure-vps-access confirm from a new SSH session first)"
  printf '%s\n' "$st" | grep -q '^rollback: not armed' && pass "no rollback is armed" || fail "no rollback is armed"
  printf '%s\n' "$st" | grep -q '^temporary public SSH rule: absent' && pass "the temporary public SSH rule is gone" || fail "the temporary public SSH rule is gone"
  expect "the rollback timer is stopped" sh -c '! systemctl is-active --quiet secure-vps-access-rollback.timer'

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
  apply) apply ;;
  rollback) rollback ;;
  check) check ;;
  *) echo "usage: $0 apply VARS_FILE | rollback VARS_FILE | check" >&2; exit 2 ;;
esac
