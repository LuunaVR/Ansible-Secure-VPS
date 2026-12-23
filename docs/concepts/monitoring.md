# Monitoring

The monitoring layer is optional and installed by its own playbook, `luunavr.secure_vps.monitoring`, so it can be applied and verified separately from the baseline. It has two parts: the monitoring agent (a small set of `vpsmon-*` tools, Python standard library only) and an optional local-only Netdata dashboard.

<div class="diagram" markdown>
[![On your server, logins, boots and alarms feed the monitoring tools, which send alerts to your Discord channels. The tools also send a heartbeat every minute to a check at an external service, which sends a silence alert to the same channels if the heartbeat stops.](../assets/diagrams/monitoring-alerts-light.png){ width="407" }](../assets/diagrams/monitoring-alerts-light.png){ .diagram-light }
[![](../assets/diagrams/monitoring-alerts-dark.png){ width="407" }](../assets/diagrams/monitoring-alerts-dark.png){ .diagram-dark aria-hidden="true" tabindex="-1" }
</div>

## Goals

One server, one owner. Alerts must be few, readable and trustworthy, because a noisy channel gets muted and then fails silently. Everything the server says about itself goes through one notification pipeline with the same rules.

## The notification pipeline

Messages are Discord embeds sent to up to four webhooks, one per channel:

| Channel | Content |
|---|---|
| Uptime | Boot and shutdown notices, and the external check's down and up alerts |
| System | Resource and service problems, Netdata alarms, filesystem freeze problems |
| Security | SSH logins, failures, bans, sudo and su use, kill-switch use, configuration changes, unexpected listeners, stopped protections |
| Digest | One summary per day |

Conventions every message follows:

- **One embed per event**, with the colour showing the severity: purple for tests, blue for information, green for recovery, amber for warnings, red for critical.
- **Short Title Case titles** and field names.
- **Discord timestamps**, so each viewer sees times in their own time zone.
- **No host name, no address, no footer.** The webhook's own name and avatar are used, and nothing that identifies the server is sent.
- **Noise control.** One-off events have a per-key cooldown, and repeats inside it are counted ("Repeats") rather than re-sent. Stateful problems are sent once, again only when the severity changes or after a long reminder interval, and followed by a recovery message with the duration. State is kept in a root-only file under a lock.
- **Command lines are never forwarded.** They can contain sensitive arguments.

Delivery uses the Python standard library (`urllib`) and honours Discord's rate limits. A message that cannot be delivered, for example during a network outage, is sent later and marked as late; see [Late messages](../reference/notifications.md#late-messages). The webhook URLs are read from a root-only file; see [Secrets and Privacy](secrets-and-privacy.md).

## Security watcher

`vpsmon-security` runs as a service with resource limits and a restricted environment. It reads the systemd journal (sshd, sudo, su, fail2ban, agent-access) and the audit log, and reports:

- SSH logins: an expected account from an expected source is informational; an unknown account or source is critical. Failed and refused logins and repeated aborted connections are warnings.
- Sudo and su failures and su use.
- fail2ban bans.
- Use of the `agent-access` kill switch.
- Changes to watched files (accounts, SSH configuration and keys, sudo rules, PAM, WireGuard, firewall, fail2ban, audit configuration, scheduled jobs, systemd units, local admin tools, kernel modules). The message lists each file as created, modified or deleted; tool working files and routine kernel-module loads are hidden.
- Unexpected listeners: a listening port that is not in the expected list (derived from the WireGuard port, SSH, Netdata and `secure_vps_services`) is critical when public and a warning when tunnel-only.
- A watched service that is not running (by default `auditd`, `fail2ban`, `ufw`, `ssh.socket`). For `ufw` the watcher asks the firewall itself, so a firewall that was switched off with `ufw disable` is reported too.

Changes you make yourself are reported too. For a quiet maintenance window, see [Pause the watchers](../how-to/operate-notifications.md#pause-the-watchers-for-maintenance).

## Boot notice

At every boot `vpsmon-boot` posts a "Back Online" message to the uptime channel and a "Server Started" message to the system channel, with whether the previous shutdown looked clean and roughly how long the server was down. A shutdown that was not clean is reported as a critical "Unexpected Reboot" on the system channel.

## Daily digest

`vpsmon-digest` runs once a day from a systemd timer. It shows short facts: uptime, CPU use and steal, memory, disk, updates and pending reboot, SSH sessions, failed SSH attempts, bans, a summary of changes, and the last handshake of each tunnel peer. Below the facts a short **Needs Attention** list appears only when something is worth acting on:

- high CPU steal, memory or disk running high, swap in use;
- a failed service or an active Netdata alarm;
- a reboot needed to finish updates;
- failed SSH attempts from outside the tunnel (counted only after the time you set in `monitoring_agent_public_ssh_closed_at`), a burst of failures inside the tunnel, or any ban.

A stale WireGuard handshake is never a finding by itself, because an on-demand tunnel is idle most of the time. You can name tunnel peers (`monitoring_agent_peer_names`) and add optional measurement CSV files (`monitoring_agent_digest_probes`) to the digest.

## Heartbeat

Nothing public is monitored from outside, so classic "ping the website" monitoring has nothing to ping. Instead the server pushes a heartbeat outward: `vpsmon-heartbeat` runs every minute and requests an HTTPS URL that you keep in a root-only file. An external dead-man's-switch service alerts you when the pings stop, which covers a whole-server failure without opening any port. See [decision 0008](../decisions/0008-external-heartbeat.md).

Set the check's period and grace time so that a normal reboot (a minute or two) does not alert but real silence does. A period of two minutes with a grace time of three minutes detects silence in about five minutes. The timer does nothing until the URL file exists, and a URL that is not HTTPS is ignored. The heartbeat is independent of every other monitor: a stopped security watcher does not stop it, because a stopped watcher does not mean the server is offline.

## Health of the monitoring itself

`vpsmon-health` runs from its own timer every five minutes and checks that the other monitoring units are running: the security watcher, the digest and heartbeat timers, the freeze monitor if selected, and Netdata if enabled. A unit that is down raises a critical **Monitoring Service Down** message on the System channel (and a reminder every six hours while it stays down); when the unit returns, a green message says so. It is independent of the security watcher and of the heartbeat, so a failed watcher is reported by a monitor that does not depend on it. While `monitoring_agent_start_watchers` is `false`, the two watchers are not expected to run.

The same check reports when the monitoring state cannot be saved, for example on a full disk, and sends the messages that could not be delivered earlier.

## Optional by design

Discord and the heartbeat can be left out and added later. Without a webhook, the monitors stay quiet: they do not crash, do not repeat a warning on every event, and do not mark anything as announced, so a problem that is still there is announced once you add the webhook. The verification shows `SKIP` for what is not configured yet.

## Netdata (optional)

`monitoring_netdata` installs Netdata with these properties:

- listens only on loopback and the server's tunnel address (loopback only without a tunnel), and accepts connections only from the tunnel network; the firewall opens its port (19999/tcp) on the tunnel interface only;
- no Cloud connection, no claiming, no anonymous statistics;
- a small set of collectors, machine-learning anomaly detection off, bounded retention (per-second data for 14 days, per-minute for 90 days, per-hour for a year);
- warnings and criticals go to the System channel through one dedicated command, `vpsmon-netdata-notify`, behind one narrow sudo rule for the unprivileged `netdata` user. The command can post to the System channel only, with `netdata-` problem keys and cleaned, length-limited text, so a compromised Netdata cannot post to another channel or silence another monitor's alert; the reboot-detection alarm is not forwarded because the boot notice already reports it;
- the repository signing key is pinned by fingerprint: the key file must hold exactly that one primary key, and the role refuses (and removes) anything else.

See [decision 0009](../decisions/0009-netdata-local-only.md).

## Optional freeze monitor

On QEMU/KVM guests whose host periodically freezes the filesystem through the guest agent, the `freeze` component records each freeze and the write stall seen by applications, and alerts only on abnormal behaviour. It is off by default. See [decision 0012](../decisions/0012-freeze-monitoring.md).

## What is deliberately not monitored

- Your workload's own health or public availability. Add that to your workload's own tooling.
- Raw command lines, file contents and log text. Only the fact that a security-relevant file changed, and which one, is reported.
- Network intrusion detection and traffic analysis.
- Raw benchmark numbers. Optional measurement CSVs are summarised and only regressions are flagged.
- Anything that would send the host name, an address or another server identifier to a third party.
- The health check itself. It watches the other monitoring units, but nothing on the server watches it. If the whole server stops, nothing on it can send a message; that is what the heartbeat is for.
