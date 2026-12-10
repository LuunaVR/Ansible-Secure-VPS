# Commands and files on the host

Everything the roles create or change on the server, with owner and mode where the roles set them. Owner is `root:root` unless stated.

## Commands

| Command | Installed by | Mode | What it does |
|---|---|---|---|
| `/usr/local/sbin/agent-access` | `accounts` | `0750` | Emergency kill switch for the automation account: `off`, `on`, `status`. See [Use the agent kill switch](../how-to/use-the-agent-kill-switch.md). |
| `/usr/local/sbin/vpsmon-notify` | `monitoring_agent` | `0750` | Send notifications: `send`, `alert`, `resolve` and `test`. `test` sends a labelled test message to every channel. |
| `/usr/local/sbin/vpsmon-security` | `monitoring_agent` | `0750` | The security watcher (run by its service; not meant to be started by hand). |
| `/usr/local/sbin/vpsmon-digest` | `monitoring_agent` | `0750` | Build and send the daily digest now. |
| `/usr/local/sbin/vpsmon-heartbeat` | `monitoring_agent` | `0750` | Ping the heartbeat URL once. Does nothing if `/etc/vpsmon/heartbeat.url` does not exist. |
| `/usr/local/sbin/vpsmon-boot` | `monitoring_agent` | `0750` | Send the boot notice (run by its service at boot). |
| `/usr/local/sbin/vpsmon-freeze` | `monitoring_agent` | `0750` | Freeze monitor: `watch` (the service), `stats [hours]` (print statistics, default 24 hours), `backfill [since]` (rebuild history from the guest agent journal). |
| `/usr/local/lib/secure-vps/verify-baseline.sh` | `verify_baseline` | `0750` | The read-only verification script. See [Verification checks](verification-checks.md). |

All of these need root.

## systemd units

| Unit | Type | Enabled by default | Purpose |
|---|---|---|---|
| `vpsmon-security.service` | long-running | yes (component `security`) | Security event watcher: journal, audit log, services and listeners. Restarts on failure, limited to 15 percent CPU and 96 MB. |
| `vpsmon-freeze.service` | long-running | no (component `freeze`) | Filesystem freeze monitor for QEMU/KVM guests. |
| `vpsmon-boot.service` | one-shot | yes (component `boot`); enabled, not started | Announces each boot. |
| `vpsmon-digest.service`, `vpsmon-digest.timer` | one-shot and timer | yes (component `digest`) | Daily digest at 14:00 UTC with up to two minutes of random delay; a missed run is made up. |
| `vpsmon-heartbeat.service`, `vpsmon-heartbeat.timer` | one-shot and timer | yes (component `heartbeat`) | Heartbeat ping 60 seconds after boot and then every 60 seconds. |
| `wg-quick@wg0.service` | service | yes | The WireGuard tunnel (the unit name follows `secure_vps_tunnel_iface`). |
| `sysstat-collect.timer` | timer | yes | One averaged activity sample per minute. |
| `auditd.service` | service | yes | Audit logging. |
| `netdata.service` | service | only with `secure_vps_netdata_enabled` | Local-only Netdata. |

Components you do not select are disabled and stopped by the monitoring playbook. Unit files are in `/etc/systemd/system/` with mode `0644`.

## Directories

| Path | Mode | Contents |
|---|---|---|
| `/etc/ssh/authorized_keys/` | `0755` | One root-owned key file per account. |
| `/etc/wireguard/` | `0700` | The tunnel configuration. |
| `/etc/vpsmon/` | `0750` | Monitoring configuration and secrets. |
| `/var/lib/vpsmon/` | `0700` | Monitoring state. |
| `/var/log/vpsmon/` | `0750` | Freeze and journal-delay CSV files. |
| `/usr/local/lib/vpsmon/` and `/usr/local/lib/vpsmon/vpsmon/` | `0755` | The monitoring Python modules. |
| `/usr/local/lib/secure-vps/` | `0755` | The verification script. |
| `/etc/agent-access/` | `0700` | Created by `agent-access off`; holds the agent's stashed key file and sudo rule. |
| `/etc/systemd/resolved.conf.d/`, `/etc/systemd/network/10-netplan-<interface>.network.d/` | `0755` (the network one) | Encrypted DNS drop-ins (only with `secure_vps_dns_dot_enabled`). |
| `/etc/systemd/system/sysstat-collect.service.d/`, `.../sysstat-collect.timer.d/` | `0755` | sysstat drop-ins. |

## Files written by the roles

### Accounts, SSH and `su`

| File | Mode | Role | Notes |
|---|---|---|---|
| `/etc/ssh/authorized_keys/<admin>` | `0644` | `accounts` | Public key, with `from="<accounts_key_from>"` in front if set. Only written when the public key variable is not empty. |
| `/etc/ssh/authorized_keys/<agent>` | `0644` | `accounts` | Same for the automation account. |
| `/etc/sudoers.d/<agent>` | `0440` | `accounts` | Passwordless sudo, only with `accounts_agent_passwordless_sudo`. Validated with `visudo`. |
| `/etc/ssh/sshd_config.d/00-hardening.conf` | `0644` | `ssh_hardening` | Key-only SSH, group allow-list, no root login. Validated with `sshd -t`; sshd is reloaded on change. |
| `/etc/cloud/cloud.cfg.d/zz-hardening.cfg` | `0644` | `ssh_hardening` | Stops cloud-init re-enabling password login. Only on hosts that have `/etc/cloud/cloud.cfg.d`. |
| `/etc/pam.d/su` | unchanged | `su_restriction` | One `pam_wheel.so use_uid group=<su group>` line is added after the line that lets root through. |

The roles also create the login group, the `su` group and the two accounts. The administrator is added to `sudo`, the login group and the `su` group; the automation account is added to the login group only.

### Kernel, DNS, audit and fail2ban

| File | Mode | Role | Notes |
|---|---|---|---|
| `/etc/sysctl.d/60-hardening.conf` | `0644` | `sysctl_hardening` | `kernel.kptr_restrict = 2`, `net.ipv4.conf.default.send_redirects = 0`, `kernel.panic = 10`. Applied with `sysctl --system`. |
| `/etc/systemd/resolved.conf.d/10-secure-vps-dot.conf` | `0644` | `dns_dot` | Strict DNS-over-TLS, DNSSEC, no fallback servers. |
| `/etc/systemd/network/10-netplan-<interface>.network.d/10-secure-vps-dns-link.conf` | `0644` | `dns_dot` | Clears the provider's plaintext resolvers and search domain from the link. |
| `/etc/audit/rules.d/60-secure-vps.rules` | `0640` | `auditd` | The audit rule set; loaded on change. |
| `/etc/audit/auditd.conf` | unchanged | `auditd` | `max_log_file`, `num_logs` and `max_log_file_action = ROTATE` lines are set. |
| `/etc/fail2ban/jail.d/99-ignore-wireguard.conf` | `0644` | `fail2ban_ignore` | `ignoreip` with loopback and the tunnel network. Only where fail2ban is installed. |

### WireGuard

| File | Mode | Role | Notes |
|---|---|---|---|
| `/etc/wireguard/<interface>.conf` | `0600` | `wireguard_bootstrap` | Created once on the first run. Contains the server private key and the peers. Never rewritten. |
| `/etc/wireguard/<interface>.pub` | `0600` | `wireguard_bootstrap` | The server's public key, for your devices (read it with sudo). Written when the configuration is created. |

### sysstat

| File | Mode | Role | Notes |
|---|---|---|---|
| `/etc/systemd/system/sysstat-collect.service.d/override.conf` | `0644` | `sysstat_tuning` | Averages a 55 second window per sample. |
| `/etc/systemd/system/sysstat-collect.timer.d/override.conf` | `0644` | `sysstat_tuning` | Runs the collection every minute. |
| `/etc/sysstat/sysstat` | unchanged | `sysstat_tuning` | `HISTORY=` is set (default 28 days). |

### Monitoring agent

| File | Mode | Notes |
|---|---|---|
| `/usr/local/lib/vpsmon/vpsmon/*.py` | `0644` | `__init__`, `boot`, `digest`, `freeze`, `heartbeat`, `notify`, `security`. |
| `/etc/systemd/system/vpsmon-*.service`, `vpsmon-*.timer` | `0644` | The units above. |
| `/etc/vpsmon/security.json` | `0600` | Rendered from your variables: account names, allowed sources, expected listeners, watched services, peer names, digest probes. Root-only because it names your accounts and sources. |
| `/etc/vpsmon/webhooks.env` | `0600` | The webhook URLs, `NAME=URL` lines. Secret. Copied from `monitoring_agent_webhooks_file`. |
| `/etc/vpsmon/heartbeat.url` | `0600` | The heartbeat ping URL. Secret. Copied from `monitoring_agent_heartbeat_url_file`. |

Files the agent creates while running:

| File | Notes |
|---|---|
| `/var/lib/vpsmon/state.json` (and a `.lock` file) | Open problems and cooldowns. Safe to delete; see [Notifications](notifications.md#cooldowns-and-recovery). |
| `/var/lib/vpsmon/freeze-probe.dat` | Scratch file of the freeze monitor's tiny write probe (freeze component only). |
| `/var/log/vpsmon/freezes.csv`, `/var/log/vpsmon/journal-lag.csv` | Freeze and journal-delay history (freeze component only). |

### Netdata (only with `secure_vps_netdata_enabled`)

| File | Mode | Notes |
|---|---|---|
| `/etc/apt/keyrings/netdata.gpg` | `0644` | Repository signing key, downloaded once; its fingerprint is checked against `monitoring_netdata_key_fingerprint` on every run. |
| `/etc/apt/sources.list.d/netdata.sources` | `0644` | The package repository. |
| `/etc/netdata/netdata.conf` | `0640`, `root:netdata` | Listens on loopback and the tunnel address only, no cloud connection, bounded retention. |
| `/etc/netdata/health_alarm_notify.conf` | `0640`, `root:netdata` | Forwards warnings and criticals to `vpsmon-notify`. |
| `/etc/netdata/go.d.conf`, `/etc/netdata/go.d/ping.conf` | `0640`, `root:netdata` | Minimal collectors and the ping checks. |
| `/etc/netdata/.opt-out-from-anonymous-statistics` | `0644` | Turns off anonymous statistics. |
| `/etc/systemd/system/netdata.service.d/10-secure-vps.conf` | `0644` | Waits for the tunnel, strips unused privileges from plugins, resource limits (25 percent CPU, 512 MB memory ceiling). |
| `/etc/sudoers.d/netdata-notify` | `0440` | One narrow rule that lets the `netdata` user run `vpsmon-notify alert` and `vpsmon-notify resolve` as root. Validated with `visudo`. |

## Firewall rules

UFW is set to deny incoming, allow outgoing. The baseline adds these rules, each only when it is absent, and never removes any rule:

| Rule | When |
|---|---|
| `allow <wireguard port>/udp` with comment `wireguard` | always |
| `allow in on <tunnel interface> to any port 22 proto tcp` with comment `ssh via wireguard` | always |
| `allow in on <tunnel interface> to any port 19999 proto tcp` with comment `netdata dashboard via wireguard` | `secure_vps_netdata_enabled` |
| `allow <port>/<protocol>` with the service id as comment | each `public` service |
| `allow in on <tunnel interface> to any port <port> proto <protocol>` with the comment `<id> via tunnel` | each `tunnel-only` service |

## Log locations

| What | Where |
|---|---|
| Monitoring services | `journalctl -u vpsmon-security` (and the other units) |
| Audit log | `/var/log/audit/audit.log`; search with `ausearch -k <key> -i`, summarise with `aureport --summary` |
| sysstat history | `/var/log/sysstat/` (read with `sadf`) |
| Kill switch use | The journal, tag `agent-access` |
