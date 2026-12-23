# Verification checks

The `luunavr.secure_vps.verify` playbook runs `verify-baseline.sh` on the host as root. It is read-only. Each check prints `PASS` or `FAIL` with a short reason, a check that does not apply to your configuration prints `SKIP`, and the script ends with `RESULT: N passed, M failed, K skipped` and exits `0` only when no check failed. About 75 checks run in a full configuration (the exact number depends on which optional features you expect).

How to run it, and what to do with failures, is in [Verify and reboot](../getting-started/verify-and-reboot.md).

## Which checks run

Always: SSH, accounts and privileges, firewall, listeners, kernel settings, services and audit, hygiene.

Conditional, following the features you selected (pass the same variables file you used for the baseline):

| Group | Runs when | Otherwise |
|---|---|---|
| Agent account checks | `accounts_agent_enabled: true` | `SKIP  agent account not enabled` |
| WireGuard, tunnel firewall rules, stale tunnel rules, fail2ban tunnel ignore | `secure_vps_wireguard_manage: true` (the default) | `SKIP  WireGuard is not managed on this host`; SSH is then checked for the rate-limit rule instead |
| fail2ban, chrony, unattended-upgrades, automatic updates | `base_packages_install: true` (the default) | `SKIP` |
| What the running sshd offers | An `ssh` client is installed on the server | `SKIP` |
| DNS | `secure_vps_dns_dot_enabled: true` | `SKIP  encrypted DNS not expected on this host` |
| Monitoring units, fail2ban's log target | `verify_baseline_expect_monitoring: true` | `SKIP  monitoring not expected on this host` |
| Discord webhook file permissions | The file exists on the host | `SKIP  Discord webhooks are not configured yet` |
| Heartbeat URL file permissions | The `heartbeat` component is selected and the file exists | `SKIP  the heartbeat URL is not configured yet` |
| Netdata | `secure_vps_netdata_enabled: true` | `SKIP  Netdata not expected on this host` |

The values the checks compare against come from your variables: account names, groups, tunnel interface and prefix, WireGuard port, `secure_vps_services` (a declared public service is expected, a tunnel-only one must stay on the tunnel), `secure_vps_extra_public_listeners` and `monitoring_agent_components`. The playbook writes them to `/var/lib/secure-vps/verify.env` (readable by root only), and the script reads them from there, so a run by hand checks the same things. An environment variable with the same name wins over the file.

## SSH (effective configuration)

Read from `sshd -T`, which combines all of sshd's configuration files. Two checks cover what that command cannot show: the daemon that is running now, and `Match` blocks.

| Check | Passes when |
|---|---|
| running sshd offers only publickey | The running daemon, asked over a connection from the server to itself, offers `publickey` and nothing else. Fails when sshd still runs with older settings than its files hold. The question uses an empty account name, so it cannot log in and does not raise a failed-login notification |
| root login off | `permitrootlogin` is `no` |
| password login off | `passwordauthentication` is `no` |
| keyboard-interactive off | `kbdinteractiveauthentication` is `no` |
| publickey only | `authenticationmethods` is `publickey` |
| root-owned key files | `authorizedkeysfile` is `/etc/ssh/authorized_keys/%u` |
| group allow-list | `allowgroups` is the SSH login group and no other group |
| TCP forwarding local only | `allowtcpforwarding` is `local` |
| agent forwarding off | `allowagentforwarding` is `no` |
| X11 forwarding off | `x11forwarding` is `no` |
| max auth tries | `maxauthtries` is `3` |
| no Match block loosens SSH | No `Match` block in `/etc/ssh/sshd_config` or its included files sets anything except restrictions: `ForceCommand`, `ChrootDirectory`, `DenyUsers`, `DenyGroups`, or a login method, forwarding or similar permission set to `no`. The failure names the setting |

## Accounts and privileges

| Check | Passes when |
|---|---|
| admin account exists | The administrator account exists |
| admin in the SSH group | The administrator belongs to the SSH login group |
| admin in the `su` group | The administrator belongs to the `su` group |
| admin in sudo | The administrator belongs to the `sudo` group |
| admin has a password for sudo | The administrator's password hash is set (sudo asks for it); fails until the cutover is confirmed (`sudo secure-vps-access confirm` asks for the password) |
| sudo asks the admin for a password | No sudo rule lets the administrator run everything without a password (`NOPASSWD: ALL` or `!authenticate`). The narrow rule for `secure-vps-access` is expected until the cutover is confirmed, and fails after it |
| agent account exists | Only with the agent account enabled: the account exists |
| agent not in the `su` group | Only with the agent account enabled: it is not in the `su` group |
| agent key file present | Only with the agent account enabled: `/etc/ssh/authorized_keys/<agent>` exists (fails while the kill switch has it in the stash) |
| su restricted by group | `/etc/pam.d/su` has an active (not commented out) `auth required pam_wheel.so use_uid group=<su group>` line |
| admin key file present | `/etc/ssh/authorized_keys/<admin>` exists |
| admin key is a valid public key | `ssh-keygen` accepts the key in that file |
| key files root-owned | Every file in `/etc/ssh/authorized_keys/` is owned by `root:root` |
| root password not empty | No empty root password in `/etc/shadow` |
| sudoers syntax valid | `visudo -c` succeeds |
| access cutover confirmed | The confirmation marker exists. Fails while the cutover is pending (public SSH may still be open): run `sudo secure-vps-access confirm` |
| admin key restricted to its source | Only after confirmation and with `accounts_key_from` set: every key line of the administrator starts with `from=` |
| no SSH rollback pending | No automatic rollback of the SSH hardening is waiting for its deadline. While one is, the hardening reverts by itself unless you run `sudo secure-vps-access confirm`; `sudo secure-vps-access status` shows when |

## Firewall (UFW)

| Check | Passes when |
|---|---|
| ufw active | `ufw status verbose` reports `Status: active` |
| default deny incoming | The default incoming policy is deny |
| ufw filters IPv6 | `/etc/default/ufw` contains `IPV6=yes` (UFW ignores IPv6 otherwise) |
| no unexpected public allow rules | No allow or limit rule for incoming traffic other than the WireGuard port and your declared public services is bound to anything but the tunnel interface (a rule without an interface, or one bound to a public interface such as `eth0`, fails). A limit rule only slows repeated connections down, so it counts as public; a rule for one address or network does not. Without the tunnel, the baseline's own limit rule for SSH is expected. Rules you added yourself are included: that is the point |
| WireGuard port allowed | With the tunnel: an allow rule for exactly the WireGuard UDP port exists |
| SSH allowed on tunnel interface only | With the tunnel: an allow rule for `22/tcp on <tunnel interface>` exists |
| no stale tunnel rules | With the tunnel: every allow or limit rule on the tunnel interface is for SSH, the Netdata port (when enabled) or a declared tunnel-only service |
| SSH is rate limited (no tunnel) | Without the tunnel: a `22/tcp LIMIT` rule exists |

## Listeners

| Check | Passes when |
|---|---|
| only expected public listeners | No socket that is neither loopback, link-local nor on the tunnel network listens except `tcp:22`, the WireGuard UDP port (with the tunnel), your declared public services, `secure_vps_extra_public_listeners`, `udp:68` when the system's own DHCP client holds it, and the UDP sockets of a program in `secure_vps_expected_udp_programs` while it runs as that entry's account. An IPv4 address on an IPv6 socket (written with `::ffff:` in front) counts as that IPv4 address, and a socket whose list of processes cannot be read completely is reported. `tcp:22` and the WireGuard port must be listening; a declared public service that is stopped is not a failure |

## WireGuard (only with the tunnel)

| Check | Passes when |
|---|---|
| interface exists | The tunnel interface exists |
| IP forwarding off | `net.ipv4.ip_forward` is `0` |
| at least one peer | `wg show` lists at least one peer |
| wg config root-only | `/etc/wireguard/<interface>.conf` is mode `600`, `root:root` |
| tunnel starts at boot | `wg-quick@<interface>` is enabled |

## Kernel settings

| Check | Passes when |
|---|---|
| kptr_restrict | `kernel.kptr_restrict` is `2` |
| panic reboot 10 s | `kernel.panic` is `10` |
| no send_redirects default | `net.ipv4.conf.default.send_redirects` is `0` |

## DNS (only with encrypted DNS enabled)

| Check | Passes when |
|---|---|
| DNS-over-TLS on | `resolvectl status` shows `+DNSOverTLS` |
| DNSSEC validation on | `resolvectl status` shows `DNSSEC=yes` |
| name resolution works | `resolvectl query -t A example.com` succeeds |
| programs use the encrypted resolver | `/etc/resolv.conf` names only the local resolver (`127.0.0.53` or `127.0.0.54`). Another address there sends the lookups of ordinary programs past the encrypted resolver |

## Services and audit

| Check | Passes when |
|---|---|
| ssh active (socket or service) | `ssh.socket` or `ssh.service` is active (images differ in which one they use) |
| `ufw` active, `auditd` active | The unit is active |
| `fail2ban` active, `chrony` active, `unattended-upgrades` active | The unit is active (skipped when `base_packages_install` is off) |
| automatic updates switched on | `apt-config dump` shows `APT::Periodic::Update-Package-Lists` and `APT::Periodic::Unattended-Upgrade` switched on, and APT's main switch `APT::Periodic::Enable` not off (skipped when `base_packages_install` is off). The baseline sets all three in `/etc/apt/apt.conf.d/52secure-vps-auto-upgrades`; the `unattended-upgrades` service alone does not install updates |
| `apt-daily.timer` active, `apt-daily-upgrade.timer` active | The timers that fetch the package lists and install the updates run (skipped when `base_packages_install` is off) |
| sysstat-collect.timer active | The resource-history timer runs |
| sysstat-collect.service not failed | The last resource sample did not fail |
| audit rules loaded | `auditctl -l` lists at least 20 rules |
| fail2ban ignores tunnel network | With the tunnel: the `sshd` jail's ignore list contains the tunnel network prefix |

## Monitoring (only when expected)

One check per component in `monitoring_agent_components`, then the secret files:

| Check | Passes when |
|---|---|
| fail2ban writes to the journal | `fail2ban-client get logtarget` names the journal or standard output, which systemd sends to the journal. The monitoring playbook sets it in `/etc/fail2ban/fail2ban.d/secure-vps-journal.local`. With a log file of its own, bans are missing from the notifications and the daily report (skipped when `base_packages_install` is off) |
| `vpsmon-security.service` active, `vpsmon-freeze.service` active | The watcher is running (freeze only if that component is selected) |
| `vpsmon-digest.timer`, `vpsmon-heartbeat.timer`, `vpsmon-health.timer` active | The timer is active |
| `vpsmon-boot.service` enabled | The one-shot boot notice is enabled |
| webhook file permissions | If `/etc/vpsmon/webhooks.env` exists: mode `600`, `root:root` |
| heartbeat URL file permissions | If the heartbeat component is selected and `/etc/vpsmon/heartbeat.url` exists: mode `600`, `root:root` |

## Netdata (only when expected)

| Check | Passes when |
|---|---|
| netdata active | The service is running |
| netdata bound narrowly | No listener on port 19999 is bound to all addresses; only loopback and the tunnel address |

## Hygiene

| Check | Passes when |
|---|---|
| no unexpected setuid binaries | A scan of the root filesystem finds no setuid file outside a list of standard system tools. The baseline already removes the setuid bit from `/usr/bin/ntfs-3g`, which some stock images ship (`base_packages_setuid_removed`). For another file: remove its package if you do not use it, or add it to that list, then run the verification again |
| secret directories not group/world readable | No file under `/etc/wireguard` or `/etc/vpsmon` is readable by group or others |

## What a pass does and does not prove

A `PASS` means the configuration and the state the script looks at are what the baseline expects. It does not prove the tunnel carries traffic (only that the interface and a peer exist), that a firewall behaves as intended from outside (test that from another machine), or that the host has not been compromised. The access cutover is the one proof that is not a configuration check: it needs you to connect through the tunnel yourself.

## Reading the output

```text
== Firewall (UFW)
PASS  ufw active
FAIL  no unexpected public allow rules  (<what was found>)
SKIP  agent account not enabled
RESULT: 57 passed, 1 failed, 4 skipped
```

The `RESULT` line is the last line; the exit code is `0` for no failures and `1` otherwise. The playbook shows only the `FAIL`, `SKIP` and `RESULT` lines; run the script by hand to see everything.

## Output when run by the playbook

When the `verify_baseline` role runs the script, failure details are withheld (the line reads "details withheld") so that task output and logs never carry account names, ports or listeners. A detail that only says what to do, such as confirming the cutover, is still shown. The behaviour follows `secure_vps_no_log`.

For the full output, run the script by hand on the server. It uses the settings of the last playbook run:

```bash
sudo bash /usr/local/lib/secure-vps/verify-baseline.sh
```
