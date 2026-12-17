# Verification checks

The `luunavr.secure_vps.verify` playbook runs `verify-baseline.sh` on the host as root. It is read-only. Each check prints `PASS` or `FAIL` with a short reason, a check that does not apply to your configuration prints `SKIP`, and the script ends with `RESULT: N passed, M failed` and exits `0` only when every check passed. About 60 checks run in a full configuration (the exact number depends on which optional features you expect).

How to run it, and what to do with failures, is in [Verify and reboot](../getting-started/verify-and-reboot.md).

## Which checks run

Always: SSH, accounts and privileges, firewall, listeners, kernel settings, services and audit, hygiene.

Conditional, following the features you selected (pass the same variables file you used for the baseline):

| Group | Runs when | Otherwise |
|---|---|---|
| Agent account checks | `accounts_agent_enabled: true` | `SKIP  agent account not enabled` |
| WireGuard, tunnel firewall rules, stale tunnel rules, fail2ban tunnel ignore | `secure_vps_wireguard_manage: true` (the default) | `SKIP  WireGuard is not managed on this host`; SSH is then checked for the rate-limit rule instead |
| fail2ban, chrony, unattended-upgrades | `base_packages_install: true` (the default) | `SKIP` |
| DNS | `secure_vps_dns_dot_enabled: true` | `SKIP  encrypted DNS not expected on this host` |
| Monitoring units | `verify_baseline_expect_monitoring: true` | not run |
| Discord webhook file permissions | The file exists on the host | `SKIP  Discord webhooks are not configured yet` |
| Heartbeat URL file permissions | The `heartbeat` component is selected and the file exists | `SKIP  the heartbeat URL is not configured yet` |
| Netdata | `secure_vps_netdata_enabled: true` | not run |

The values the checks compare against come from your variables: account names, groups, tunnel interface and prefix, WireGuard port, `secure_vps_services` (a declared public service is expected, a tunnel-only one must stay on the tunnel), `secure_vps_extra_public_listeners` and `monitoring_agent_components`.

## SSH (effective configuration)

Read from `sshd -T`, so they reflect what sshd really enforces, not just what a file says.

| Check | Passes when |
|---|---|
| root login off | `permitrootlogin` is `no` |
| password login off | `passwordauthentication` is `no` |
| keyboard-interactive off | `kbdinteractiveauthentication` is `no` |
| publickey only | `authenticationmethods` is `publickey` |
| root-owned key files | `authorizedkeysfile` is `/etc/ssh/authorized_keys/%u` |
| group allow-list | `allowgroups` is the SSH login group |
| TCP forwarding local only | `allowtcpforwarding` is `local` |
| agent forwarding off | `allowagentforwarding` is `no` |
| X11 forwarding off | `x11forwarding` is `no` |
| max auth tries | `maxauthtries` is `3` |

## Accounts and privileges

| Check | Passes when |
|---|---|
| admin account exists | The administrator account exists |
| admin in the SSH group | The administrator belongs to the SSH login group |
| admin in the `su` group | The administrator belongs to the `su` group |
| admin in sudo | The administrator belongs to the `sudo` group |
| admin has a password for sudo | The administrator's password hash is set (sudo asks for it); fails until the cutover is confirmed (`sudo secure-vps-access confirm` asks for the password) |
| agent account exists | Only with the agent account enabled: the account exists |
| agent not in the `su` group | Only with the agent account enabled: it is not in the `su` group |
| agent key file present | Only with the agent account enabled: `/etc/ssh/authorized_keys/<agent>` exists (fails while the kill switch has it in the stash) |
| su restricted by group | `/etc/pam.d/su` contains `pam_wheel.so use_uid group=<su group>` |
| admin key file present | `/etc/ssh/authorized_keys/<admin>` exists |
| admin key is a valid public key | `ssh-keygen` accepts the key in that file |
| key files root-owned | Every file in `/etc/ssh/authorized_keys/` is owned by `root:root` |
| root password not empty | No empty root password in `/etc/shadow` |
| sudoers syntax valid | `visudo -c` succeeds |
| access cutover confirmed | The confirmation marker exists. Fails while the cutover is pending (public SSH may still be open): run `sudo secure-vps-access confirm` |
| admin key restricted to its source | Only after confirmation and with `accounts_key_from` set: the administrator's key line starts with `from=` |

## Firewall (UFW)

| Check | Passes when |
|---|---|
| ufw active | `ufw status verbose` reports `Status: active` |
| default deny incoming | The default incoming policy is deny |
| ufw filters IPv6 | `/etc/default/ufw` contains `IPV6=yes` (UFW ignores IPv6 otherwise) |
| no unexpected public allow rules | No allow-in rule other than the WireGuard port and your declared public services is bound to anything but the tunnel interface (a rule without an interface, or one bound to a public interface such as `eth0`, fails). Rules you added yourself are included: that is the point |
| WireGuard port allowed | With the tunnel: the WireGuard UDP port is allowed |
| SSH allowed on tunnel interface only | With the tunnel: a `22/tcp on <tunnel interface>` rule exists |
| no stale tunnel rules | With the tunnel: every allow rule on the tunnel interface is for SSH, the Netdata port (when enabled) or a declared tunnel-only service |
| SSH is rate limited (no tunnel) | Without the tunnel: a `22/tcp LIMIT` rule exists |

## Listeners

| Check | Passes when |
|---|---|
| only expected public listeners | No socket that is neither loopback, link-local nor on the tunnel network listens except `tcp:22`, the WireGuard UDP port (with the tunnel), your declared public services, `secure_vps_extra_public_listeners`, `udp:68` when the system's own DHCP client holds it, and the UDP sockets of a program in `secure_vps_expected_udp_programs` while it runs as that entry's account. `tcp:22` and the WireGuard port must be listening; a declared public service that is stopped is not a failure |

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

## Services and audit

| Check | Passes when |
|---|---|
| ssh active (socket or service) | `ssh.socket` or `ssh.service` is active (images differ in which one they use) |
| `ufw` active, `auditd` active | The unit is active |
| `fail2ban` active, `chrony` active, `unattended-upgrades` active | The unit is active (skipped when `base_packages_install` is off) |
| sysstat-collect.timer active | The resource-history timer runs |
| sysstat-collect.service not failed | The last resource sample did not fail |
| audit rules loaded | `auditctl -l` lists at least 20 rules |
| fail2ban ignores tunnel network | With the tunnel: the `sshd` jail's ignore list contains the tunnel network prefix |

## Monitoring (only when expected)

One check per component in `monitoring_agent_components`, then the secret files:

| Check | Passes when |
|---|---|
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
RESULT: 57 passed, 1 failed
```

The `RESULT` line is the last line; the exit code is `0` for no failures and `1` otherwise. The playbook shows only the `FAIL` and `RESULT` lines; run the script by hand to see everything.

## Output when run by the playbook

When the `verify_baseline` role runs the script, failure details are withheld (the line reads "details withheld") so that task output and logs never carry account names, ports or listeners. Run `/usr/local/lib/secure-vps/verify-baseline.sh` by hand on the server, as root, for the full output. The behaviour follows `secure_vps_no_log`.
