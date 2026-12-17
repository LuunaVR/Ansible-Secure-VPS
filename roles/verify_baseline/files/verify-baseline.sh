#!/bin/bash
# Baseline verification: checks a server against the documented secured baseline and prints PASS/FAIL per check.
# Runs locally on the server (as root) or through SSH:   ssh host 'sudo bash -s' < verify-baseline.sh
# Environment-specific values come from environment variables (the verify_baseline role sets them from the same variables as the other roles); defaults are generic.
#   VERIFY_ADMIN_USER VERIFY_AGENT_USER VERIFY_SSH_GROUP VERIFY_SU_GROUP VERIFY_TUNNEL_IFACE VERIFY_TUNNEL_PREFIX VERIFY_WG_PORT
#   VERIFY_DNS_DOT (yes/no) VERIFY_EXPECT_NETDATA (yes/no) VERIFY_EXPECT_MONITORING (yes/no)
#   VERIFY_MONITORING_COMPONENTS (space separated: security boot digest heartbeat freeze)
#   VERIFY_EXTRA_LISTENERS (space separated proto:port entries that are expected publicly besides SSH and WireGuard, for example udp:68 on a DHCP host)
#   VERIFY_SERVICES (space separated proto:port:exposure entries, the services this host declares; a public one is expected, a tunnel-only one is expected on the tunnel)
#   VERIFY_UDP_PROGRAMS (space separated program:user entries: UDP sockets that program holds while it runs as that account are expected on any port)
#   VERIFY_TUNNEL (yes/no: WireGuard managed) VERIFY_AGENT_ENABLED (yes/no) VERIFY_BASE_PACKAGES (yes/no) VERIFY_STATE_DIR VERIFY_KEY_FROM
# Exit code: 0 when every check passes, 1 otherwise.
set -u
ADMIN="${VERIFY_ADMIN_USER:-admin}"; AGENT="${VERIFY_AGENT_USER:-agent}"; SSHG="${VERIFY_SSH_GROUP:-ssh-users}"; SUG="${VERIFY_SU_GROUP:-su-allowed}"
TIF="${VERIFY_TUNNEL_IFACE:-wg0}"; WGPORT="${VERIFY_WG_PORT:-51820}"
# The tunnel prefix (the first three parts of the tunnel network, with the dot): given by the playbook, or read from the tunnel's own configuration
# when the script is run by hand. With no tunnel it matches no address, so no listener is taken for a tunnel one.
TPFX="${VERIFY_TUNNEL_PREFIX:-$(sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*\([0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\.\)[0-9].*/\1/p' "/etc/wireguard/$TIF.conf" 2>/dev/null | head -n 1)}"
TPFX="${TPFX:-none.}"
DOT="${VERIFY_DNS_DOT:-no}"; NETDATA="${VERIFY_EXPECT_NETDATA:-no}"; MON="${VERIFY_EXPECT_MONITORING:-no}"
TUNNEL="${VERIFY_TUNNEL:-yes}"; AGENT_ON="${VERIFY_AGENT_ENABLED:-no}"; BASE="${VERIFY_BASE_PACKAGES:-yes}"
SERVICES="${VERIFY_SERVICES:-}"; STATE="${VERIFY_STATE_DIR:-/var/lib/secure-vps}"; KEYFROM="${VERIFY_KEY_FROM:-}"
COMPONENTS="${VERIFY_MONITORING_COMPONENTS:-security boot digest heartbeat health}"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
skip() { printf 'SKIP  %s\n' "$1"; }
# Failure details hold real values (account names, ports, addresses, listeners). They are withheld when VERIFY_REDACT=yes, which is the default
# when the script is run by the playbook, so that task output and logs never carry them. Run the script by hand on the host to see them.
bad()  { FAIL=$((FAIL+1)); if [ "${VERIFY_REDACT:-no}" = "yes" ]; then printf 'FAIL  %s  (details withheld)\n' "$1"; else printf 'FAIL  %s  (%s)\n' "$1" "$2"; fi; }
check() { # name, expected, actual
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$2', got '$3'"; fi
}
has() { # name, haystack, needle
  if printf '%s' "$2" | grep -qF -- "$3"; then ok "$1"; else bad "$1" "missing '$3'"; fi
}

echo "== SSH (effective configuration)"
S=$(sshd -T 2>/dev/null)
sv() { printf '%s\n' "$S" | awk -v k="$1" '$1==k{ $1=""; sub(/^ /,""); print; exit}'; }
check "root login off"            "no"        "$(sv permitrootlogin)"
check "password login off"        "no"        "$(sv passwordauthentication)"
check "keyboard-interactive off"  "no"        "$(sv kbdinteractiveauthentication)"
check "publickey only"            "publickey" "$(sv authenticationmethods)"
check "root-owned key files"      "/etc/ssh/authorized_keys/%u" "$(sv authorizedkeysfile)"
check "group allow-list"          "$SSHG"     "$(sv allowgroups)"
check "TCP forwarding local only" "local"     "$(sv allowtcpforwarding)"
check "agent forwarding off"      "no"        "$(sv allowagentforwarding)"
check "X11 forwarding off"        "no"        "$(sv x11forwarding)"
check "max auth tries"            "3"         "$(sv maxauthtries)"

echo "== Accounts and privileges"
id "$ADMIN" >/dev/null 2>&1 && ok "admin account exists" || bad "admin account exists" "$ADMIN missing"
has "admin in $SSHG" "$(id -nG "$ADMIN" 2>/dev/null)" "$SSHG"
has "admin in $SUG"  "$(id -nG "$ADMIN" 2>/dev/null)" "$SUG"
has "admin in sudo"  "$(id -nG "$ADMIN" 2>/dev/null)" "sudo"
case "$(awk -F: -v u="$ADMIN" '$1==u{print $2}' /etc/shadow 2>/dev/null)" in
  '$'*) ok "admin has a password for sudo" ;;
  *) bad "admin has a password for sudo" "none set yet: it is chosen when you run sudo secure-vps-access confirm" ;;
esac
if [ "$AGENT_ON" = "yes" ]; then
  id "$AGENT" >/dev/null 2>&1 && ok "agent account exists" || bad "agent account exists" "$AGENT missing"
  printf '%s' "$(id -nG "$AGENT" 2>/dev/null)" | grep -qw "$SUG" && bad "agent not in $SUG" "agent is a member" || ok "agent not in $SUG"
  [ -f "/etc/ssh/authorized_keys/$AGENT" ] && ok "agent key file present (or access switched off)" || bad "agent key file present" "missing (agent access may be switched off)"
else
  skip "agent account not enabled"
fi
has "su restricted by group" "$(cat /etc/pam.d/su 2>/dev/null)" "pam_wheel.so use_uid group=$SUG"
[ -f "/etc/ssh/authorized_keys/$ADMIN" ] && ok "admin key file present" || bad "admin key file present" "missing"
if [ -f "/etc/ssh/authorized_keys/$ADMIN" ]; then
  head -n 1 "/etc/ssh/authorized_keys/$ADMIN" | sed 's/^from="[^"]*" //' | ssh-keygen -l -f /dev/stdin >/dev/null 2>&1 && ok "admin key is a valid public key" || bad "admin key is a valid public key" "ssh-keygen rejects it"
fi
check "key files root-owned" "root:root" "$(stat -c '%U:%G' /etc/ssh/authorized_keys/* 2>/dev/null | sort -u | tr '\n' ' ' | sed 's/ $//')"
[ -z "$(awk -F: '$1=="root"&&$2==""{print 1}' /etc/shadow)" ] && ok "root password not empty" || bad "root password not empty" "EMPTY"
visudo -c >/dev/null 2>&1 && ok "sudoers syntax valid" || bad "sudoers syntax valid" "visudo -c failed"
if [ -f "$STATE/access-confirmed" ]; then
  ok "access cutover confirmed"
  if [ -n "$KEYFROM" ]; then
    case "$(head -n 1 "/etc/ssh/authorized_keys/$ADMIN" 2>/dev/null)" in from=*) ok "admin key restricted to its source" ;; *) bad "admin key restricted to its source" "no from= restriction" ;; esac
  fi
else
  bad "access cutover confirmed" "pending: run sudo secure-vps-access confirm from a new session"
fi

echo "== Firewall (UFW)"
U=$(ufw status verbose 2>/dev/null)
has "ufw active" "$U" "Status: active"
has "default deny incoming" "$U" "deny (incoming)"
grep -q '^IPV6=yes' /etc/default/ufw 2>/dev/null && ok "ufw filters IPv6" || bad "ufw filters IPv6" "IPV6=yes is not set in /etc/default/ufw"
PUB=$(printf '%s\n' "$U" | awk '/ALLOW IN/' | grep -v "$WGPORT/udp" | grep -v " on $TIF " | sed 's/  */ /g')  # public: not bound to the tunnel interface (a rule bound to a public interface such as eth0 counts too)
# A declared public service is expected, so its rule is not an exposure; a tunnel-only one must stay on the tunnel interface.
for s in $SERVICES; do
  IFS=: read -r s_proto s_port s_exp <<EOF
$s
EOF
  [ "$s_exp" = public ] || continue
  PUB=$(printf '%s\n' "$PUB" | grep -vE "^$s_port/$s_proto( |\$)")
done
[ -z "$PUB" ] && ok "no unexpected public allow rules" || bad "no unexpected public allow rules" "$(echo "$PUB" | head -2 | tr '\n' ';')"
if [ "$TUNNEL" = "yes" ]; then
  has "WireGuard port allowed" "$U" "$WGPORT/udp"
  has "SSH allowed on tunnel interface only" "$U" "22/tcp on $TIF"
  EXPECT_TP=" 22 "
  [ "$NETDATA" = yes ] && EXPECT_TP="$EXPECT_TP 19999 "
  for s in $SERVICES; do
    IFS=: read -r s_proto s_port s_exp <<EOF
$s
EOF
    [ "$s_exp" = tunnel-only ] && EXPECT_TP="$EXPECT_TP $s_port "
  done
  STALE=""
  for p in $(printf '%s\n' "$U" | awk -v t="$TIF" '/ALLOW IN/ && index($0, " on " t " ") { split($1, a, "/"); print a[1] }' | sort -u); do
    case " $EXPECT_TP " in *" $p "*) ;; *) STALE="$STALE $p" ;; esac
  done
  [ -z "$STALE" ] && ok "no stale tunnel rules" || bad "no stale tunnel rules" "ports:$STALE"
else
  printf '%s' "$U" | grep -qE '^22/tcp +LIMIT' && ok "SSH is rate limited (no tunnel)" || bad "SSH is rate limited (no tunnel)" "no limit rule for 22/tcp"
fi

echo "== Listeners"
# What may listen on a public address (anything that is not loopback, link-local or on the tunnel network). SSH and, with the tunnel, the WireGuard
# port belong to the baseline and must be listening. Declared public services, VERIFY_EXTRA_LISTENERS and the DHCP client's udp:68 may listen: a
# declared service that is stopped is not a failure here (the watcher and the service checks are what report a stopped service).
REQUIRED=" tcp:22"
[ "$TUNNEL" = "yes" ] && REQUIRED="$REQUIRED udp:$WGPORT"
ALLOWED="$REQUIRED"
for s in $SERVICES; do
  IFS=: read -r s_proto s_port s_exp <<EOF
$s
EOF
  [ "$s_exp" = public ] && ALLOWED="$ALLOWED $s_proto:$s_port"
done
# A provider that assigns the address by DHCP leaves the system's DHCP client listening on udp:68. That port is allowed when, and only when, the
# DHCP client itself holds it; anything else on udp:68 still fails the check.
ss -H -lunp 'sport = :68' 2>/dev/null | grep -qE 'users:\(\("(systemd-network|dhclient|dhcpcd|NetworkManager)"' && ALLOWED="$ALLOWED udp:68"
# shellcheck disable=SC2086  # VERIFY_EXTRA_LISTENERS and ALLOWED are space separated lists on purpose
ALLOWED=" $(printf '%s\n' $ALLOWED ${VERIFY_EXTRA_LISTENERS:-} | sort -u | tr '\n' ' ')"
# Some programs open UDP sockets on random ports for their own traffic (a game server's Steam library does this at every start). Such a socket is
# allowed when every process that holds it is a declared program AND the socket belongs to that program's account: ss shows the process name cut to
# 15 characters and the socket's uid (left out for root, so root is never matched). A missing account matches nothing. A socket on a port that is
# already allowed is kept, so a program's own declared ports still count as listening. The firewall checks are not changed.
UDP_OWNERS=""
for e in ${VERIFY_UDP_PROGRAMS:-}; do
  e_uid=$(id -u "${e#*:}" 2>/dev/null) || continue
  [ "$e_uid" -gt 0 ] 2>/dev/null || continue
  UDP_OWNERS="$UDP_OWNERS $(printf '%.15s' "${e%%:*}"):$e_uid"
done
PUBL=$(ss -H -ltunpe | awk -v tp="$TPFX" -v owners="$UDP_OWNERS " -v allowed="$ALLOWED" '
  function expected_udp(line,   rest, uid, n, name) {
    if (owners == " ") return 0
    uid = 0
    if (match(line, /uid:[0-9]+/)) uid = substr(line, RSTART + 4, RLENGTH - 4)
    rest = line; n = 0
    while (match(rest, /\("[^"]+",pid=/)) {
      name = substr(rest, RSTART + 2, RLENGTH - 8)
      if (index(owners, " " name ":" uid " ") == 0) return 0
      n++; rest = substr(rest, RSTART + RLENGTH)
    }
    return n > 0
  }
  { addr = $5; sub(/:[0-9]+$/, "", addr); gsub(/[\[\]]/, "", addr); port = $5; sub(/.*:/, "", port)
    if (addr ~ /^127\./ || addr == "::1" || addr ~ /^fe80/ || addr ~ ("^" tp)) next
    if ($1 == "udp" && index(allowed, " udp:" port " ") == 0 && expected_udp($0)) next
    print $1 ":" port }' | sort -u | tr '\n' ' ' | sed 's/ $//')
UNEXPECTED=""; MISSING=""
for l in $PUBL; do case "$ALLOWED" in *" $l "*) ;; *) UNEXPECTED="$UNEXPECTED $l" ;; esac; done
for l in $REQUIRED; do case " $PUBL " in *" $l "*) ;; *) MISSING="$MISSING $l" ;; esac; done
if [ -z "$UNEXPECTED$MISSING" ]; then ok "only expected public listeners"
else bad "only expected public listeners" "not allowed:${UNEXPECTED:- none}; not listening:${MISSING:- none}"; fi

echo "== WireGuard"
if [ "$TUNNEL" = "yes" ]; then
  ip link show "$TIF" >/dev/null 2>&1 && ok "interface $TIF exists" || bad "interface $TIF exists" "missing"
  check "IP forwarding off" "0" "$(sysctl -n net.ipv4.ip_forward)"
  [ "$(wg show "$TIF" peers 2>/dev/null | wc -l)" -ge 1 ] && ok "at least one peer" || bad "at least one peer" "none"
  check "wg config root-only" "600 root:root" "$(stat -c '%a %U:%G' /etc/wireguard/$TIF.conf 2>/dev/null)"
  systemctl is-enabled "wg-quick@$TIF" >/dev/null 2>&1 && ok "tunnel starts at boot" || bad "tunnel starts at boot" "not enabled"
else
  skip "WireGuard is not managed on this host"
fi

echo "== Kernel settings"
check "kptr_restrict"  "2" "$(sysctl -n kernel.kptr_restrict)"
check "panic reboot 10 s" "10" "$(sysctl -n kernel.panic)"
check "no send_redirects default" "0" "$(sysctl -n net.ipv4.conf.default.send_redirects)"

echo "== DNS"
if [ "$DOT" = "yes" ]; then
  R=$(resolvectl status 2>/dev/null)
  has "DNS-over-TLS on" "$R" "+DNSOverTLS"
  has "DNSSEC validation on" "$R" "DNSSEC=yes"
  resolvectl query -t A example.com >/dev/null 2>&1 && ok "name resolution works" || bad "name resolution works" "query failed"
else
  skip "encrypted DNS not expected on this host"
fi

echo "== Services and audit"
# sshd runs either socket-activated (ssh.socket) or as a plain service (ssh.service), depending on the image; either is fine
if systemctl is-active --quiet ssh.socket || systemctl is-active --quiet ssh.service; then ok "ssh active (socket or service)"; else bad "ssh active (socket or service)" "neither ssh.socket nor ssh.service is running"; fi
for s in ufw auditd; do systemctl is-active --quiet "$s" && ok "$s active" || bad "$s active" "not running"; done
if [ "$BASE" = "yes" ]; then
  for s in fail2ban chrony unattended-upgrades; do systemctl is-active --quiet "$s" && ok "$s active" || bad "$s active" "not running"; done
else
  skip "fail2ban, chrony and unattended-upgrades are provided another way on this host"
fi
systemctl is-active --quiet sysstat-collect.timer && ok "sysstat-collect.timer active" || bad "sysstat-collect.timer active" "not running"
systemctl is-failed --quiet sysstat-collect.service && bad "sysstat-collect.service not failed" "the last sample failed" || ok "sysstat-collect.service not failed"
[ "$(auditctl -l 2>/dev/null | wc -l)" -ge 20 ] && ok "audit rules loaded" || bad "audit rules loaded" "$(auditctl -l 2>/dev/null | wc -l) rules"
if [ "$TUNNEL" = "yes" ] && [ "$BASE" = "yes" ]; then
  has "fail2ban ignores tunnel network" "$(fail2ban-client get sshd ignoreip 2>/dev/null)" "${TPFX}"
fi
if [ "$MON" = "yes" ]; then
  for c in $COMPONENTS; do
    case "$c" in
      security|freeze) u="vpsmon-$c.service"; systemctl is-active --quiet "$u" && ok "$u active" || bad "$u active" "not running" ;;
      digest|heartbeat|health) u="vpsmon-$c.timer"; systemctl is-active --quiet "$u" && ok "$u active" || bad "$u active" "not running" ;;
      boot) systemctl is-enabled --quiet vpsmon-boot.service && ok "vpsmon-boot.service enabled" || bad "vpsmon-boot.service enabled" "not enabled" ;;
    esac
  done
  # Discord and the heartbeat can be set up later: a missing file is not a failure, a file with the wrong permissions is.
  if [ -e /etc/vpsmon/webhooks.env ]; then
    check "webhook file permissions" "600 root:root" "$(stat -c '%a %U:%G' /etc/vpsmon/webhooks.env 2>/dev/null)"
  else
    skip "Discord webhooks are not configured yet (they can be added later)"
  fi
  case " $COMPONENTS " in
    *" heartbeat "*)
      if [ -e /etc/vpsmon/heartbeat.url ]; then
        check "heartbeat URL file permissions" "600 root:root" "$(stat -c '%a %U:%G' /etc/vpsmon/heartbeat.url 2>/dev/null)"
      else
        skip "the heartbeat URL is not configured yet (it can be added later)"
      fi ;;
  esac
fi
if [ "$NETDATA" = "yes" ]; then
  systemctl is-active --quiet netdata && ok "netdata active" || bad "netdata active" "not running"
  NL=$(ss -H -ltn | awk '{print $4}' | grep ':19999$' | sed 's/:19999//' | sort | tr '\n' ' ' | sed 's/ $//')
  case "$NL" in *0.0.0.0*|*'*'*|*'['*) bad "netdata bound narrowly" "$NL";; *) ok "netdata bound narrowly";; esac
fi

echo "== Hygiene"
SU=$(find / -xdev -perm -4000 -type f 2>/dev/null | grep -vE "^/usr/(bin|lib|libexec|sbin)/(sudo|su|mount|umount|passwd|chsh|chfn|gpasswd|newgrp|pkexec|fusermount3|ssh-keysign|dbus-daemon-launch-helper|polkit-agent-helper-1|unix_chkpwd|chage|expiry|at|crontab|write|wall)$|cargo/bin|sudo.ws|sudo-rs|su-rs|openssh/ssh-keysign|dbus-1.0|netdata/plugins.d/cgroup-network" | tr '\n' ' ')
[ -z "$SU" ] && ok "no unexpected setuid binaries" || bad "no unexpected setuid binaries" "$SU"
[ -z "$(find /etc/wireguard /etc/vpsmon -type f -perm /077 2>/dev/null)" ] && ok "secret directories not group/world readable" || bad "secret directories not group/world readable" "$(find /etc/wireguard /etc/vpsmon -type f -perm /077 2>/dev/null | tr '\n' ' ')"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
