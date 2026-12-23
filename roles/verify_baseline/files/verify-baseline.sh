#!/bin/bash
# Baseline verification: checks a server against the documented secured baseline and prints PASS/FAIL per check.
# Runs locally on the server (as root) or through SSH:   ssh host 'sudo bash -s' < verify-baseline.sh
# Environment-specific values come from the settings file the verify_baseline role writes (/var/lib/secure-vps/verify.env, from the same variables as the other
# roles), so a run by hand checks the same things as the playbook. An environment variable wins over the file; without either, the defaults are generic.
#   VERIFY_ADMIN_USER VERIFY_AGENT_USER VERIFY_SSH_GROUP VERIFY_SU_GROUP VERIFY_TUNNEL_IFACE VERIFY_TUNNEL_PREFIX VERIFY_WG_PORT
#   VERIFY_DNS_DOT (yes/no) VERIFY_EXPECT_NETDATA (yes/no) VERIFY_EXPECT_MONITORING (yes/no)
#   VERIFY_MONITORING_COMPONENTS (space separated: security boot digest heartbeat freeze)
#   VERIFY_EXTRA_LISTENERS (space separated proto:port entries that are expected publicly besides SSH and WireGuard, for example udp:5353;
#     the DHCP client's udp:68 is recognised and needs no entry)
#   VERIFY_SERVICES (space separated proto:port:exposure entries, the services this host declares; a public one is expected, a tunnel-only one is expected on the tunnel)
#   VERIFY_UDP_PROGRAMS (space separated program:user entries: UDP sockets that program holds while it runs as that account are expected on any port)
#   VERIFY_TUNNEL (yes/no: WireGuard managed) VERIFY_AGENT_ENABLED (yes/no) VERIFY_BASE_PACKAGES (yes/no) VERIFY_STATE_DIR VERIFY_KEY_FROM
# Exit code: 0 when every check passes, 1 otherwise.
set -u
export LC_ALL=C  # the checks read what the commands print, in English
# The file is read line by line and never run: only VERIFY_ names are taken from it, and their values are kept as plain text.
if [ -r /var/lib/secure-vps/verify.env ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    [[ "$line" =~ ^(VERIFY_[A-Z_]+)=(.*)$ ]] || continue
    name=${BASH_REMATCH[1]}
    [ -n "${!name+set}" ] || export "$name=${BASH_REMATCH[2]}"
  done < /var/lib/secure-vps/verify.env
fi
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
PASS=0; FAIL=0; SKIPPED=0
ok()   { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
skip() { SKIPPED=$((SKIPPED+1)); printf 'SKIP  %s\n' "$1"; }
# Failure details hold real values (account names, ports, addresses, listeners). They are withheld when VERIFY_REDACT=yes, which is the default
# when the script is run by the playbook, so that task output and logs never carry them. Run the script by hand on the host to see them.
bad()  { FAIL=$((FAIL+1)); if [ "${VERIFY_REDACT:-no}" = "yes" ]; then printf 'FAIL  %s  (details withheld)\n' "$1"; else printf 'FAIL  %s  (%s)\n' "$1" "$2"; fi; }
# The same for a detail that says what to do and holds no value of this host: it is always shown.
advise() { FAIL=$((FAIL+1)); printf 'FAIL  %s  (%s)\n' "$1" "$2"; }
check() { # name, expected, actual
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$2', got '$3'"; fi
}
has() { # name, haystack, needle
  if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "missing '$3'"; fi
}

echo "== SSH (effective configuration)"
# sshd -T reads the files. The running daemon can still be on older settings (a reload that never happened), so it is asked itself which login methods it
# offers. The empty account name matches no account, so nothing can log in and the security watcher does not take the question for a failed login.
if command -v ssh >/dev/null 2>&1; then
  AT=$(ss -H -ltn 'sport = :22' 2>/dev/null | awk 'NR==1{ a=$4; sub(/:22$/,"",a); gsub(/[\[\]]/,"",a); if (a=="0.0.0.0" || a=="*") a="127.0.0.1"; if (a=="::") a="::1"; print a }')
  OFFERED=$(timeout 5 ssh -n -F /dev/null -l "" -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR "${AT:-127.0.0.1}" true 2>&1 | sed -n 's/.*Permission denied (\(.*\)).*/\1/p')
  if [ "$OFFERED" = publickey ]; then ok "running sshd offers only publickey"
  else advise "running sshd offers only publickey" "it offers '${OFFERED:-no answer}': load the settings with sudo systemctl reload ssh, then run this again"; fi
else
  skip "the running sshd was not asked what it offers (no ssh client on this host)"
fi
S=$(sshd -T 2>/dev/null)
# Every value of a keyword, each once: sshd -T prints one line for each AllowGroups group.
declare -A SV
while read -r key value; do
  [ -n "$key" ] || continue
  case " ${SV[$key]:-} " in *" $value "*) ;; *) SV[$key]="${SV[$key]:+${SV[$key]} }$value" ;; esac
done <<< "$S"
check "root login off"            "no"        "${SV[permitrootlogin]:-}"
check "password login off"        "no"        "${SV[passwordauthentication]:-}"
check "keyboard-interactive off"  "no"        "${SV[kbdinteractiveauthentication]:-}"
check "publickey only"            "publickey" "${SV[authenticationmethods]:-}"
check "root-owned key files"      "/etc/ssh/authorized_keys/%u" "${SV[authorizedkeysfile]:-}"
check "group allow-list"          "$SSHG"     "${SV[allowgroups]:-}"
check "TCP forwarding local only" "local"     "${SV[allowtcpforwarding]:-}"
check "agent forwarding off"      "no"        "${SV[allowagentforwarding]:-}"
check "X11 forwarding off"        "no"        "${SV[x11forwarding]:-}"
check "max auth tries"            "3"         "${SV[maxauthtries]:-}"
# sshd -T does not show what a Match block changes for some connections. A block may only hold settings that take something away; any other one fails.
# shellcheck disable=SC2046  # the Include patterns are expanded on purpose
if ! LOOSER=$(shopt -s nullglob; cd /etc/ssh 2>/dev/null && awk '
  FNR == 1 { inside = 0 }  # a Match block ends with its file
  { sub(/^[ \t]+/, ""); sub(/[ \t]*=[ \t]*/, " "); key = tolower($1) }
  key == "" || key ~ /^#/ { next }
  key == "match" { inside = 1; next }
  !inside || key ~ /^(forcecommand|chrootdirectory|denyusers|denygroups)$/ { next }
  tolower($2) == "no" && key ~ /^(password|pubkey|kbdinteractive|gssapi|kerberos|hostbased)authentication$/ { next }
  tolower($2) == "no" && key ~ /^(permit(rootlogin|emptypasswords|tty|tunnel|userrc)|allow(tcp|agent|streamlocal)forwarding|x11forwarding|gatewayports)$/ { next }
  !seen[key]++ { printf "%s ", $1 }
' sshd_config $(sed -n 's/^[[:space:]]*include[[:space:]=][[:space:]]*//Ip' sshd_config) 2>/dev/null); then
  advise "no Match block loosens SSH" "the files of the sshd configuration could not be read"
elif [ -z "$LOOSER" ]; then ok "no Match block loosens SSH"
else advise "no Match block loosens SSH" "a Match block sets ${LOOSER% } for some connections, which the checks above cannot see: remove it from the sshd configuration"; fi

echo "== Accounts and privileges"
id "$ADMIN" >/dev/null 2>&1 && ok "admin account exists" || bad "admin account exists" "$ADMIN missing"
has "admin in $SSHG" "$(id -nG "$ADMIN" 2>/dev/null)" "$SSHG"
has "admin in $SUG"  "$(id -nG "$ADMIN" 2>/dev/null)" "$SUG"
has "admin in sudo"  "$(id -nG "$ADMIN" 2>/dev/null)" "sudo"
case "$(awk -F: -v u="$ADMIN" '$1==u{print $2}' /etc/shadow 2>/dev/null)" in
  '$'*) ok "admin has a password for sudo" ;;
  *) advise "admin has a password for sudo" "none set yet: it is chosen when you run sudo secure-vps-access confirm" ;;
esac
# Until the cutover is confirmed, one narrow rule lets the administrator run the access tool without a password.
SL=$(sudo -n -l -U "$ADMIN" 2>/dev/null </dev/null)
if printf '%s\n' "$SL" | grep -qE 'NOPASSWD: ([A-Z]+: )*([^:]*[ ,])?ALL *(,|$)|!authenticate'; then
  advise "sudo asks the admin for a password" "a sudo rule lets the administrator run everything without one: look for NOPASSWD in /etc/sudoers and /etc/sudoers.d"
elif [ -f "$STATE/access-confirmed" ] && printf '%s\n' "$SL" | grep -q 'NOPASSWD: .*/secure-vps-access'; then
  advise "sudo asks the admin for a password" "the rule for the time before the confirmation is still there: remove /etc/sudoers.d/secure-vps-bootstrap"
elif printf '%s\n' "$SL" | grep -q 'may run the following'; then ok "sudo asks the admin for a password"
else advise "sudo asks the admin for a password" "sudo lists no rule for the administrator"; fi
if [ "$AGENT_ON" = "yes" ]; then
  id "$AGENT" >/dev/null 2>&1 && ok "agent account exists" || bad "agent account exists" "$AGENT missing"
  printf '%s' "$(id -nG "$AGENT" 2>/dev/null)" | grep -qw "$SUG" && bad "agent not in $SUG" "agent is a member" || ok "agent not in $SUG"
  [ -f "/etc/ssh/authorized_keys/$AGENT" ] && ok "agent key file present" || bad "agent key file present" "missing (agent access may be switched off)"
else
  skip "agent account not enabled"
fi
grep -qE "^auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]+use_uid[[:space:]]+group=$SUG([[:space:]]|\$)" /etc/pam.d/su 2>/dev/null && ok "su restricted by group" || bad "su restricted by group" "no active pam_wheel.so line for $SUG in /etc/pam.d/su"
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
    # every key line in the file, not only the first one
    awk '/^[ \t]*(#|$)/ { next } { keys++ } !/^from=/ { open = 1 } END { exit !(keys && !open) }' "/etc/ssh/authorized_keys/$ADMIN" 2>/dev/null && ok "admin key restricted to its source" || bad "admin key restricted to its source" "a key line has no from= restriction"
  fi
else
  advise "access cutover confirmed" "pending: run sudo secure-vps-access confirm from a new session"
fi
if [ -e "$STATE/rollback/deadline" ]; then
  advise "no SSH rollback pending" "the SSH hardening reverts by itself unless you run sudo secure-vps-access confirm from a new session; sudo secure-vps-access status shows when"
else ok "no SSH rollback pending"; fi

echo "== Firewall (UFW)"
U=$(ufw status verbose 2>/dev/null)
has "ufw active" "$U" "Status: active"
has "default deny incoming" "$U" "deny (incoming)"
grep -q '^IPV6=yes' /etc/default/ufw 2>/dev/null && ok "ufw filters IPv6" || bad "ufw filters IPv6" "IPV6=yes is not set in /etc/default/ufw"
# A rule for one address or network is not public. One for "any address, source port 53" is: a sender chooses its own port.
PUB=$(printf '%s\n' "$U" | grep -E '(ALLOW|LIMIT) IN' | grep -vE ' IN +([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]*)(/[0-9]+)?( |$)' | grep -vE "^$WGPORT/udp( |\$)" | grep -vE " on $TIF +(ALLOW|LIMIT) IN" | sed 's/  */ /g')  # public: not bound to the tunnel interface (a rule bound to a public interface such as eth0 counts too); a limit rule lets everyone in too, only more slowly
[ "$TUNNEL" = yes ] || PUB=$(printf '%s\n' "$PUB" | grep -vE '^22/tcp( \(v6\))? LIMIT IN ')  # the baseline's own SSH rule on a host without a tunnel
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
  printf '%s\n' "$U" | grep -qE "^$WGPORT/udp .*ALLOW IN" && ok "WireGuard port allowed" || bad "WireGuard port allowed" "no allow rule for $WGPORT/udp"
  printf '%s\n' "$U" | grep -qE "^22/tcp on $TIF +ALLOW IN" && ok "SSH allowed on tunnel interface only" || bad "SSH allowed on tunnel interface only" "no allow rule for 22/tcp on $TIF"
  EXPECT_TP=" 22 "
  [ "$NETDATA" = yes ] && EXPECT_TP="$EXPECT_TP 19999 "
  for s in $SERVICES; do
    IFS=: read -r s_proto s_port s_exp <<EOF
$s
EOF
    [ "$s_exp" = tunnel-only ] && EXPECT_TP="$EXPECT_TP $s_port "
  done
  STALE=""
  for p in $(printf '%s\n' "$U" | awk -v t="$TIF" '/(ALLOW|LIMIT) IN/ && index($0, " on " t " ") { split($1, a, "/"); print a[1] }' | sort -u); do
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
# 15 characters and, right after the list of holders, the socket's uid (left out for root, so root is never matched). A missing account matches nothing.
# A line whose holders cannot all be read is not matched either: a process chooses its own name. A socket on a port that is already allowed is kept, so a
# program's own declared ports still count as listening. The firewall checks are not changed.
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
    if (match(line, /\)\) uid:[0-9]+ /)) uid = substr(line, RSTART + 7, RLENGTH - 8)
    rest = line; n = 0
    while (match(rest, /\("[^"]+",pid=/)) {
      name = substr(rest, RSTART + 2, RLENGTH - 8)
      if (index(owners, " " name ":" uid " ") == 0) return 0
      n++; rest = substr(rest, RSTART + RLENGTH)
    }
    return n > 0 && n == gsub(/,pid=/, "", line)
  }
  { addr = $5; sub(/:[0-9]+$/, "", addr); gsub(/[\[\]]/, "", addr); port = $5; sub(/.*:/, "", port)
    if (addr ~ /^::ffff:[0-9.]+$/) sub(/^::ffff:/, "", addr)  # an IPv4 address on an IPv6 socket
    if (addr ~ /^127\./ || addr == "::1" || addr ~ /^fe80/ || index(addr, tp) == 1) next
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
  # Programs read /etc/resolv.conf: one that names another resolver sends their lookups past the encrypted one, in plaintext.
  awk '$1 == "nameserver" { n++; if ($2 != "127.0.0.53" && $2 != "127.0.0.54") other = 1 } END { exit !(n && !other) }' /etc/resolv.conf 2>/dev/null && ok "programs use the encrypted resolver" || advise "programs use the encrypted resolver" "/etc/resolv.conf does not name only 127.0.0.53: it should be a link to /run/systemd/resolve/stub-resolv.conf"
else
  skip "encrypted DNS not expected on this host"
fi

echo "== Services and audit"
# sshd runs either socket-activated (ssh.socket) or as a plain service (ssh.service), depending on the image; either is fine
if systemctl is-active --quiet ssh.socket || systemctl is-active --quiet ssh.service; then ok "ssh active (socket or service)"; else bad "ssh active (socket or service)" "neither ssh.socket nor ssh.service is running"; fi
for s in ufw auditd; do systemctl is-active --quiet "$s" && ok "$s active" || bad "$s active" "not running"; done
if [ "$BASE" = "yes" ]; then
  for s in fail2ban chrony unattended-upgrades; do systemctl is-active --quiet "$s" && ok "$s active" || bad "$s active" "not running"; done
  # That service only helps at shutdown. APT's own settings and timers decide whether updates are installed.
  apt-config dump 2>/dev/null | awk '
    { key = tolower($1); value = $2; gsub(/[";]/, "", value); set[key] = value }
    function on(name) { return set[name] != "" && set[name] != "0" }
    END { exit !(on("apt::periodic::update-package-lists") && on("apt::periodic::unattended-upgrade") && set["apt::periodic::enable"] != "0") }
  ' && ok "automatic updates switched on" || advise "automatic updates switched on" "APT::Periodic::Update-Package-Lists and APT::Periodic::Unattended-Upgrade must be \"1\", and APT::Periodic::Enable not \"0\": see apt-config dump APT::Periodic"
  for s in apt-daily.timer apt-daily-upgrade.timer; do systemctl is-active --quiet "$s" && ok "$s active" || bad "$s active" "not running"; done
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
  if [ "$BASE" = "yes" ]; then
    # The security watcher and the daily report read bans from the journal, so fail2ban has to write there and not to a file of its own.
    fail2ban-client get logtarget 2>/dev/null | grep -qwiE 'SYSOUT|STDOUT|STDERR|SYSTEMD-JOURNAL' && ok "fail2ban writes to the journal" || advise "fail2ban writes to the journal" "bans are not reported: apply the monitoring playbook again, it sets the log target"
  fi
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
else
  skip "monitoring not expected on this host"
fi
if [ "$NETDATA" = "yes" ]; then
  systemctl is-active --quiet netdata && ok "netdata active" || bad "netdata active" "not running"
  NL=$(ss -H -ltn | awk '{print $4}' | grep ':19999$' | sed 's/:19999//' | sort | tr '\n' ' ' | sed 's/ $//')
  case "$NL" in *0.0.0.0*|*'*'*|*'['*) bad "netdata bound narrowly" "$NL";; *) ok "netdata bound narrowly";; esac
else
  skip "Netdata not expected on this host"
fi

echo "== Hygiene"
SU=$(find / -xdev -perm -4000 -type f 2>/dev/null | grep -vE "^/usr/(bin|lib|libexec|sbin)/(sudo|su|mount|umount|passwd|chsh|chfn|gpasswd|newgrp|pkexec|fusermount3|ssh-keysign|dbus-daemon-launch-helper|(polkit-1/)?polkit-agent-helper-1|unix_chkpwd|chage|expiry|at|crontab|write|wall)$|cargo/bin|sudo.ws|sudo-rs|su-rs|openssh/ssh-keysign|dbus-1.0|netdata/plugins.d/cgroup-network" | tr '\n' ' ')
[ -z "$SU" ] && ok "no unexpected setuid binaries" || bad "no unexpected setuid binaries" "$SU"
[ -z "$(find /etc/wireguard /etc/vpsmon -type f -perm /077 2>/dev/null)" ] && ok "secret directories not group/world readable" || bad "secret directories not group/world readable" "$(find /etc/wireguard /etc/vpsmon -type f -perm /077 2>/dev/null | tr '\n' ' ')"

echo
echo "RESULT: $PASS passed, $FAIL failed, $SKIPPED skipped"
[ "$FAIL" -eq 0 ]
