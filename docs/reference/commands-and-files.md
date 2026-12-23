# Commands and files on the host

Everything the roles create or change on the server, with owner and mode where the roles set them. Owner is `root:root` unless stated.

## Commands

| Command | Installed by | Mode | What it does |
|---|---|---|---|
| `/usr/local/sbin/secure-vps-access` | `access_cutover` | `0750` | The staged access cutover: `status`, `confirm` (run with sudo from a new session through the tunnel), `rollback`. See [First run](../getting-started/first-run.md) and [decision 0013](../decisions/0013-staged-access-cutover.md). `arm`, `disarm` and `tick` are internal. |
| `/usr/local/sbin/agent-access` | `accounts` (only with `accounts_agent_enabled`) | `0750` | Emergency kill switch for the automation account: `off`, `on`, `status`. See [Use the agent kill switch](../how-to/use-the-agent-kill-switch.md). |
| `/usr/local/sbin/vpsmon-notify` | `monitoring_agent` | `0750` | Send notifications: `send`, `alert`, `resolve` and `test`. `test` sends a labelled test message to every channel. |
| `/usr/local/sbin/vpsmon-netdata-notify` | `monitoring_agent` | `0750` | The only command Netdata's alarm script may run as root: `alert` and `resolve`, system channel only, Netdata-specific problem keys. |
| `/usr/local/sbin/vpsmon-health` | `monitoring_agent` | `0750` | Check that the monitoring services are running and report a stopped one on the system channel, and send the messages that could not be delivered earlier (run by its timer). |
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
| `vpsmon-heartbeat.service`, `vpsmon-heartbeat.timer` | one-shot and timer | yes (component `heartbeat`) | Heartbeat ping 60 seconds after boot and then every 60 seconds. Independent of every other monitor. |
| `vpsmon-health.service`, `vpsmon-health.timer` | one-shot and timer | yes (component `health`) | Every five minutes, checks that the other monitoring units (and Netdata) are running and reports a stopped one on the system channel. |
| `secure-vps-access-rollback.service`, `.timer` | one-shot and timer | no; enabled only while a rollback is armed | Checks every minute whether the cutover confirmation window has passed and then restores the previous SSH configuration. |
| `wg-quick@wg0.service` | service | yes | The WireGuard tunnel (the unit name follows `secure_vps_tunnel_iface`). |
| `sysstat-collect.timer` | timer | yes | One averaged activity sample per minute. |
| `auditd.service` | service | yes | Audit logging. |
| `netdata.service` | service | only with `secure_vps_netdata_enabled` | Local-only Netdata. |

Components you do not select are disabled and stopped by the monitoring playbook. Unit files are in `/etc/systemd/system/` with mode `0644`.

## Directories

| Path | Mode | Contents |
|---|---|---|
| `/etc/ssh/authorized_keys/` | `0755` | One root-owned key file per account. |
| `/var/lib/secure-vps/` and `/var/lib/secure-vps/rollback/` | `0700` | The settings of the last verification, and the access cutover state: the confirmation marker, and the recorded previous SSH configuration and rollback deadline while one is armed. |
| `/etc/wireguard/` | `0700` | The tunnel configuration. |
| `/etc/vpsmon/` | `0750` | Monitoring configuration and secrets. |
| `/var/lib/vpsmon/` | `0700` | Monitoring state. |
| `/var/log/vpsmon/` | `0750` | Freeze and journal-delay CSV files. |
| `/usr/local/lib/vpsmon/` and `/usr/local/lib/vpsmon/vpsmon/` | `0755` | The monitoring Python modules. |
| `/usr/local/lib/secure-vps/` | `0755` | The verification script. |
| `/etc/agent-access/` | `0700` | Created by `agent-access off`; holds the agent's stashed key file and sudo rule. |
| `/etc/systemd/resolved.conf.d/`, `/etc/systemd/network/10-netplan-<interface>.network.d/` | `0755` | Encrypted DNS drop-ins (only with `secure_vps_dns_dot_enabled`). |
| `/etc/systemd/system/sysstat-collect.service.d/`, `.../sysstat-collect.timer.d/` | `0755` | sysstat drop-ins. |

## Files written by the roles

### Accounts, SSH and `su`

| File | Mode | Role | Notes |
|---|---|---|---|
| `/etc/ssh/authorized_keys/<admin>` | `0644` | `accounts` | Public key, with `from="<accounts_key_from>"` in front once the access cutover is confirmed and the variable is set. Always written from the key that is in place: the variable, or the existing managed key when the variable is empty. |
| `/etc/ssh/authorized_keys/<agent>` | `0644` | `accounts` | Same for the automation account. Only with `accounts_agent_enabled`. |
| `/etc/sudoers.d/<agent>` | `0440` | `accounts` | Passwordless sudo, only with `accounts_agent_enabled` and `accounts_agent_passwordless_sudo`. Validated with `visudo`. |
| `/etc/sudoers.d/secure-vps-bootstrap` | `0440` | `accounts` | Lets the administrator run only `secure-vps-access confirm` and `secure-vps-access status` without a password, until the access cutover is confirmed; `confirm` removes it. |
| `/etc/ssh/sshd_config.d/00-hardening.conf` | `0644` | `ssh_hardening` | Key-only SSH, group allow-list, no root login. Validated with `sshd -t`; sshd is reloaded on change. When it changes, the previous version is recorded under `/var/lib/secure-vps/rollback/` first. |
| `/var/lib/secure-vps/access-confirmed` | `0600` | `access_cutover`, `secure-vps-access` | Records that the access cutover was confirmed, and for which access mode (tunnel or public). |
| `/etc/cloud/cloud.cfg.d/zz-hardening.cfg` | `0644` | `ssh_hardening` | Stops cloud-init re-enabling password login. Only on hosts that have `/etc/cloud/cloud.cfg.d`. |
| `/etc/pam.d/su` | unchanged | `su_restriction` | One `pam_wheel.so use_uid group=<su group>` line is added after the line that lets root through. |

The roles also create the login group, the `su` group and the administrator account. The administrator is added to `sudo`, the login group and the `su` group; the automation account, when enabled, is added to the login group only.

### Packages, kernel, DNS, audit and fail2ban

| File | Mode | Role | Notes |
|---|---|---|---|
| `fail2ban`, `chrony`, `unattended-upgrades` (packages) | n/a | `base_packages` | Installed and started unless `base_packages_install` is off. `python3-systemd` comes with fail2ban, so it can read the journal. |
| `/etc/apt/apt.conf.d/52secure-vps-auto-upgrades` | `0644` | `base_packages` | Switches the daily package list update and the automatic security updates on. Not written when `base_packages_install` is off. |
| `/usr/bin/ntfs-3g` and other files you list in `base_packages_setuid_removed` | setuid bit removed | `base_packages` | The tools stay installed and work for root. |
| `/etc/sysctl.d/60-hardening.conf` | `0644` | `sysctl_hardening` | `kernel.kptr_restrict = 2`, `net.ipv4.conf.default.send_redirects = 0`, `kernel.panic = 10`. Applied with `sysctl --system`. |
| `/etc/systemd/resolved.conf.d/10-secure-vps-dot.conf` | `0644` | `dns_dot` | Strict DNS-over-TLS, DNSSEC, no fallback servers. Removed again if, right after this run added it, names stop resolving or `/etc/resolv.conf` names another resolver. |
| `/etc/systemd/network/10-netplan-<interface>.network.d/10-secure-vps-dns-link.conf` | `0644` | `dns_dot` | Clears the provider's plaintext resolvers and search domain from the link. |
| `/etc/audit/rules.d/60-secure-vps.rules` | `0640` | `auditd` | The audit rule set, rendered from a template (32-bit system calls on x86_64 and aarch64, plus `auditd_extra_watches`); loaded on change. It records full command lines, so never type a secret on one. |
| `/etc/audit/auditd.conf` | unchanged | `auditd` | `max_log_file`, `num_logs` and `max_log_file_action = ROTATE` lines are set. |
| `/etc/default/ufw` | unchanged | `ufw_baseline` | The `IPV6=` line is set to `yes`. |
| `/etc/fail2ban/jail.d/99-ignore-wireguard.conf` | `0644` | `fail2ban_ignore` | `ignoreip` with loopback and the tunnel network. Only with the tunnel, and only where fail2ban is installed. |
| `/etc/fail2ban/jail.d/secure-vps-sshd.conf` | `0644` | `base_packages` | Makes the SSH jail read the systemd journal, with or without the tunnel. Not written when `base_packages_install` is off. |

### WireGuard

| File | Mode | Role | Notes |
|---|---|---|---|
| `/etc/wireguard/<interface>.conf` | `0600` | `wireguard_bootstrap` | Created once, by the `tunnel` playbook or the first baseline run. Contains the server private key and the peers. Never rewritten. |
| `/etc/wireguard/<interface>.pub` | `0600` | `wireguard_bootstrap` | The server's public key, for your devices (`sudo secure-vps-access status` shows it). Written when the configuration is created. |

### sysstat

| File | Mode | Role | Notes |
|---|---|---|---|
| `/etc/systemd/system/sysstat-collect.service.d/override.conf` | `0644` | `sysstat_tuning` | Averages a 55 second window per sample. |
| `/etc/systemd/system/sysstat-collect.timer.d/override.conf` | `0644` | `sysstat_tuning` | Runs the collection every minute. |
| `/etc/sysstat/sysstat` | unchanged | `sysstat_tuning` | `HISTORY=` is set (default 28 days). |

### Verification

| File | Mode | Role | Notes |
|---|---|---|---|
| `/var/lib/secure-vps/verify.env` | `0600` | `verify_baseline` | What the last `verify` run expected of this host, so the script checks the same things when you run it by hand. |

### Monitoring agent

| File | Mode | Notes |
|---|---|---|
| `/usr/local/lib/vpsmon/vpsmon/*.py` | `0644` | `__init__`, `boot`, `digest`, `freeze`, `health`, `heartbeat`, `netdata_bridge`, `notify`, `security`. |
| `/etc/systemd/system/vpsmon-*.service`, `vpsmon-*.timer` | `0644` | The units above. |
| `/etc/vpsmon/security.json` | `0600` | Rendered from your variables: account names, allowed sources, expected listeners, watched services, the units the health check expects, the tunnel interface, peer names, digest probes. Root-only because it names your accounts and sources. |
| `/etc/vpsmon/webhooks.env` | `0600` | The webhook URLs, `NAME=URL` lines. Secret. Copied from `monitoring_agent_webhooks_file`. Optional: without it the monitors stay quiet. |
| `/etc/vpsmon/heartbeat.url` | `0600` | The heartbeat ping URL. Secret. Copied from `monitoring_agent_heartbeat_url_file`. Optional. |
| `/etc/fail2ban/fail2ban.d/secure-vps-journal.local` | `0644` | Makes fail2ban log to the systemd journal, where the watcher and the digest read its bans. Only where fail2ban is installed. |

Files the agent creates while running:

| File | Notes |
|---|---|
| `/var/lib/vpsmon/state.json` (and a `.lock` file) | Open problems and cooldowns. Safe to delete; see [Notifications](notifications.md#cooldowns-and-recovery). |
| `/var/lib/vpsmon/undelivered.json` (and a `.lock` file) | Messages that still have to be delivered; see [Late messages](notifications.md#late-messages). |
| `/run/vpsmon/` | Holds the two files above while the disk cannot be written. In memory, so it is gone after a reboot. |
| `/var/lib/vpsmon/freeze-probe.dat` | Scratch file of the freeze monitor's tiny write probe (freeze component only). |
| `/var/log/vpsmon/freezes.csv`, `/var/log/vpsmon/journal-lag.csv` | Freeze and journal-delay history (freeze component only). |

### Netdata (only with `secure_vps_netdata_enabled`)

| File | Mode | Notes |
|---|---|---|
| `/etc/apt/keyrings/netdata.gpg` | `0644` | Repository signing key, downloaded once. It must hold exactly one primary key, and it must be the one pinned in `monitoring_netdata_key_fingerprint`; otherwise the key and the repository entry are removed and nothing is installed. |
| `/etc/apt/sources.list.d/netdata.sources` | `0644` | The package repository. |
| `/etc/netdata/netdata.conf` | `0640`, `root:netdata` | Listens on loopback and the tunnel address only (loopback only without a tunnel), no cloud connection, bounded retention. |
| `/etc/netdata/health_alarm_notify.conf` | `0640`, `root:netdata` | Forwards warnings and criticals to `vpsmon-netdata-notify`. |
| `/etc/netdata/go.d.conf`, `/etc/netdata/go.d/ping.conf` | `0640`, `root:netdata` | Minimal collectors and the ping checks. |
| `/etc/netdata/.opt-out-from-anonymous-statistics` | `0644` | Turns off anonymous statistics. |
| `/etc/systemd/system/netdata.service.d/10-secure-vps.conf` | `0644` | Waits for the tunnel interface, strips unused privileges from plugins, resource limits (25 percent CPU, 512 MB memory ceiling). |
| `/etc/sudoers.d/netdata-notify` | `0440` | One narrow rule that lets the `netdata` user run `vpsmon-netdata-notify alert` and `vpsmon-netdata-notify resolve` as root. Validated with `visudo`. |

## Firewall rules

UFW is set to deny incoming, allow outgoing, with IPv6 handling on. The baseline adds these rules, each only when it is absent. Every rule carries a comment that starts with `secure-vps:`; the baseline removes only such rules, and only when they are no longer wanted. It never removes a rule without that comment (see [decision 0014](../decisions/0014-firewall-rule-ownership.md)):

| Rule | Comment | When |
|---|---|---|
| `allow <wireguard port>/udp` | `secure-vps: wireguard` | with the tunnel (the `tunnel` playbook adds the same rule early when the firewall is already on) |
| `allow in on <tunnel interface> to any port 22 proto tcp` | `secure-vps: ssh via tunnel` | with the tunnel |
| `limit 22/tcp` | `secure-vps: ssh rate limited` | without the tunnel |
| `allow 22/tcp` | `secure-vps: transitional ssh` | with the tunnel, while the access cutover is unconfirmed and SSH was reachable from the internet before; removed by `secure-vps-access confirm` |
| `allow in on <tunnel interface> to any port 19999 proto tcp` | `secure-vps: netdata via tunnel` | `secure_vps_netdata_enabled` with the tunnel |
| `allow <port>/<protocol>` | `secure-vps: <id>` | each `public` service |
| `allow in on <tunnel interface> to any port <port> proto <protocol>` | `secure-vps: <id> via tunnel` | each `tunnel-only` service |

## Log locations

| What | Where |
|---|---|
| Monitoring services | `journalctl -u vpsmon-security` (and the other units) |
| Audit log | `/var/log/audit/audit.log`; search with `ausearch -k <key> -i`, summarise with `aureport --summary` |
| sysstat history | `/var/log/sysstat/` (read with `sadf`) |
| fail2ban | `journalctl -u fail2ban`, once the monitoring agent is installed |
| Kill switch use | The journal, tag `agent-access` |
| Access cutover | The journal, tag `secure-vps-access` |
