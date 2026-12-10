# Verification checks

The `luunavr.secure_vps.verify` playbook runs `verify-baseline.sh` on the host as root. It is read-only. Each check prints `PASS` or `FAIL` with a short reason, and the script ends with `RESULT: N passed, M failed` and exits `0` only when every check passed. About 56 checks run in a full configuration (the exact number depends on which optional features you expect).

How to run it, and what to do with failures, is in [Verify and reboot](../getting-started/verify-and-reboot.md).

## Which checks run

Always: SSH, accounts and privileges, firewall, listeners, WireGuard, kernel settings, services and audit, hygiene.

Conditional:

| Group | Runs when |
|---|---|
| DNS | `secure_vps_dns_dot_enabled: true` (otherwise one `SKIP` line) |
| Monitoring | `verify_baseline_expect_monitoring: true` |
| Netdata | `secure_vps_netdata_enabled: true` |

The values the checks compare against come from your variables (account names, groups, tunnel interface and prefix, WireGuard port, `monitoring_agent_components`).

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
| agent account exists | The automation account exists |
| admin in the SSH group | The administrator belongs to the SSH login group |
| admin in the `su` group | The administrator belongs to the `su` group |
| agent not in the `su` group | The automation account is not in the `su` group |
| su restricted by group | `/etc/pam.d/su` contains `pam_wheel.so use_uid group=<su group>` |
| admin key file present | `/etc/ssh/authorized_keys/<admin>` exists |
| agent key file present | `/etc/ssh/authorized_keys/<agent>` exists (fails while the kill switch has it in the stash) |
| key files root-owned | Every file in `/etc/ssh/authorized_keys/` is owned by `root:root` |
| root password not empty | No empty root password in `/etc/shadow` |
| sudoers syntax valid | `visudo -c` succeeds |

## Firewall (UFW)

| Check | Passes when |
|---|---|
| ufw active | `ufw status verbose` reports `Status: active` |
| default deny incoming | The default incoming policy is deny |
| no public allow rules except WireGuard | No allow-in rule other than the WireGuard port that is not bound to the tunnel interface (a rule without an interface, or one bound to a public interface such as `eth0`, fails) (a `public` service you declared fails this check by design) |
| WireGuard port allowed | The WireGuard UDP port is allowed |
| SSH allowed on tunnel interface only | A `22/tcp on <tunnel interface>` rule exists |

## Listeners

| Check | Passes when |
|---|---|
| only expected public listeners | The only sockets that are neither loopback, link-local nor on the tunnel network are `tcp:22` and the WireGuard UDP port (a `public` service you declared fails this check by design) |

## WireGuard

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
| `ufw` active | The unit is active |
| `fail2ban` active | The unit is active |
| `auditd` active | The unit is active |
| `chrony` active | The unit is active |
| `unattended-upgrades` active | The unit is active |
| audit rules loaded | `auditctl -l` lists at least 20 rules |
| fail2ban ignores tunnel network | The `sshd` jail's ignore list contains the tunnel network prefix |

## Monitoring (only when expected)

One check per component in `monitoring_agent_components`, then the secret file:

| Check | Passes when |
|---|---|
| `vpsmon-security.service` active, `vpsmon-freeze.service` active | The watcher is running (freeze only if that component is selected) |
| `vpsmon-digest.timer` active, `vpsmon-heartbeat.timer` active | The timer is active |
| `vpsmon-boot.service` enabled | The one-shot boot notice is enabled |
| webhook file permissions | `/etc/vpsmon/webhooks.env` is mode `600`, `root:root` |

## Netdata (only when expected)

| Check | Passes when |
|---|---|
| netdata active | The service is running |
| netdata bound narrowly | No listener on port 19999 is bound to all addresses; only loopback and the tunnel address |

## Hygiene

| Check | Passes when |
|---|---|
| no unexpected setuid binaries | A scan of the root filesystem finds no setuid file outside a list of standard system tools. A stock image can ship an extra one (for example `/usr/bin/ntfs-3g`); remove the package if you do not use it (`apt-get purge ntfs-3g`), then run the verification again |
| secret directories not group/world readable | No file under `/etc/wireguard` or `/etc/vpsmon` is readable by group or others |

## Reading the output

```text
== Firewall (UFW)
PASS  ufw active
FAIL  no public allow rules except WireGuard  (<what was found>)
RESULT: 54 passed, 1 failed
```

The `RESULT` line is the last line; the exit code is `0` for no failures and `1` otherwise. The playbook shows only the `FAIL` and `RESULT` lines; run the script by hand to see everything.

## Output when run by the playbook

When the `verify_baseline` role runs the script, failure details are withheld (the line reads "details withheld") so that task output and logs never carry account names, ports or listeners. Run `/usr/local/lib/secure-vps/verify-baseline.sh` by hand on the server, as root, for the full output. The behaviour follows `secure_vps_no_log`.
