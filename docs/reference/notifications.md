# Notifications

What the monitoring agent sends, where, and how it keeps the channels quiet. For day-to-day handling see [Operate notifications](../how-to/operate-notifications.md).

## Format and privacy

- Messages are Discord **embeds**, one per event. The webhook's own name and avatar are used, so messages do not repeat the word "VPS".
- No footer, no host name, no server address and no identifier is ever included. Times use Discord timestamps (the embed timestamp and relative times), shown in each viewer's own time zone.
- Command lines are never forwarded. Security messages name accounts, sources and changed files, never what was typed.
- Titles and field names are Title Case with small words in lowercase. Words that carry their own spelling (acronyms, product names, paths, anything with digits or dots) are left alone.
- Webhook URLs are read from `/etc/vpsmon/webhooks.env` (root only) and never appear on a command line.

## Channels

| Channel | Webhook name | Carries |
|---|---|---|
| uptime | `VPS_UPTIME` | The boot notice **Back Online**. Silence alerts from your external heartbeat service arrive here when you connect that service to this channel. |
| system | `VPS_SYSTEM` | **Server Started** or **Unexpected Reboot**, filesystem freeze alerts, Netdata alarms, problems of the monitoring itself. |
| security | `VPS_SECURITY` | SSH logins and failures, `sudo` and `su` use, bans, changes to watched files, listener and service problems, kill switch use, a confirmed or rolled back SSH hardening. |
| digest | `VPS_DIGEST` | One **Daily Digest** per day. |

## Severities and colours

| Severity | Colour | Icon | Used for |
|---|---|---|---|
| test | purple | test tube | `vpsmon-notify test` |
| info | blue | blue circle | Routine facts: an expected login, a normal start |
| ok | green | check mark | Good news: a recovery, a normal digest, back online |
| warning | amber | warning sign | Something to look at |
| critical | red | rotating light | Something to act on now |

## Messages by source

### Security watcher (channel: security)

| Title | Severity | When | Fields |
|---|---|---|---|
| Admin Login | info | The administrator logged in from an expected source | User |
| Agent Session | info | An account listed in `monitoring_agent_agent_users` logged in from an expected source | User |
| Unexpected SSH Login | critical | A successful login by an account that is neither the administrator nor listed in `monitoring_agent_agent_users`, or from a source outside `monitoring_agent_allowed_sources` (when that list is not empty) | User, Source |
| SSH Login Failed | warning | A failed key or password attempt | User, Method, Source |
| SSH Login Refused | warning | An invalid user, or an account not allowed by the login group | User, Source |
| Repeated Aborted Connections | warning | Three or more pre-authentication aborts within ten minutes | User, Source |
| Sudo Failed, Su Failed | warning | A failed authentication, a wrong password, or a user who may not use it | none |
| Su Used | info | A successful `su` | By, To |
| Agent Access Revoked, Agent Access Restored | warning, info | The [kill switch](../how-to/use-the-agent-kill-switch.md) was used | none |
| Address Banned | critical (without the tunnel: warning, at most every 6 hours) | fail2ban banned an address | Address |
| *Area* Changed | warning or info | A watched file changed (see below) | By, Tool |
| Security Service Down: *unit* | critical | A unit in `monitoring_agent_watched_services` is not active. For `ufw`, also when the firewall was switched off with `ufw disable` | Service |
| Unexpected Public Listener *proto:port* | critical | A socket listens outside the tunnel network and is not expected | Listener |
| Unexpected Tunnel Listener *proto:port* | warning | A socket on a tunnel address is not expected | Listener |

**Configuration changes.** The audit log is watched, and changes are grouped into one message after a 90-second quiet period. The title names the area, for example **SSH Config Changed**. Areas that raise a **warning**: SSH Config, SSH Keys, Sudo Rules, Accounts, PAM Config, WireGuard Config. Areas that raise **info**: Firewall Config, Fail2ban Config, Audit Config, Scheduled Jobs, Services (systemd units), Admin Tools (`/usr/local/sbin`), Kernel Modules. The description lists up to six files as bullets, each marked created, modified or deleted when the audit record says so, followed by "and N more". Tool working files (for example Ansible's temporary files) are hidden, and automatic kernel module loads by the system are not reported.

### Access cutover (channel: security)

Sent by `secure-vps-access` once the monitoring agent is installed.

| Title | Severity | When |
|---|---|---|
| Access Cutover Confirmed | info | `sudo secure-vps-access confirm` succeeded |
| SSH Hardening Rolled Back | warning | The SSH hardening was put back to what it was, by hand or because the time ran out |

### Boot notice (channels: system and uptime)

| Title | Channel | Severity | Fields |
|---|---|---|---|
| Server Started | system | info | Last Shutdown (Clean, Not clean or Unknown), Downtime |
| Unexpected Reboot | system | critical | Last Shutdown, Downtime; "No normal shutdown was logged." |
| Back Online | uptime | ok | Last Shutdown, Downtime |

### Freeze monitor (channel: system, optional)

For QEMU/KVM guests whose host periodically freezes the filesystem. Only abnormal behaviour is reported; a lone short freeze is normal and silent.

| Title | Severity | When |
|---|---|---|
| Long Freeze: N s | warning from 3 s, critical from 10 s | A completed freeze was long. Fields: Freeze, Write Stall, Load |
| Freeze Taking Long | warning | A freeze has not ended after 10 s and a test write is stuck |
| Freeze Not Released | critical | The same after 60 s |
| Freeze Ended | ok | The stuck state cleared (with Duration) |
| Freezes Stopped | info | No freeze for 30 minutes after a regular pattern was seen |
| Freezes Resumed | ok | They came back |

### Monitoring health (channel: system)

Sent by the health check, which runs from its own timer and does not depend on the security watcher or the heartbeat. It looks again after 30 seconds before it reports a service, so a restart is not reported.

| Title | Severity | When |
|---|---|---|
| Monitoring Service Down: *unit* | critical | A monitoring unit that should be running is not (repeated every six hours while it stays down). Field: Service |
| *unit* Is Running Again | ok | The unit is back, with Duration |
| Monitoring Cannot Save Its State | critical | `/var/lib/vpsmon` cannot be written, for example because the disk is full. Alerts are still sent, but some may be repeated |
| Monitoring Can Save Its State Again | ok | It can be written again, with Duration |

### Netdata (channel: system, optional)

Netdata's alarm sender forwards only warnings and criticals, through one dedicated command (`vpsmon-netdata-notify`) that can post to this channel only.

| Title | Severity | Fields |
|---|---|---|
| Alarm: *name* | warning or critical | Status, Value; the description is Netdata's own text |
| Alarm Cleared: *name* | ok | Duration |

### Daily digest (channel: digest)

Sent once a day at 14:00 UTC (a randomised delay of up to two minutes, and sent after boot if the server was off at that time). The embed is green with the description "All normal." when nothing needs attention, and amber with a **Needs Attention** bullet list otherwise.

Fields: Uptime; CPU (24h Avg) with busy and steal percentages; Memory; Disk; Freezes (24h) and Journal Delays (24h) if the freeze monitor is installed; Tunnel (Last Handshake) per peer; Updates with whether a reboot is needed; SSH Sessions (24h); Failed SSH (24h); Bans (24h); Changes (24h) by area. Optional measurement CSVs (`monitoring_agent_digest_probes`) add a network field and week-on-week trend flags.

It flags only meaningful findings: high CPU steal, memory above 85 percent, swap in use, disk above 80 percent, a pending reboot, failed systemd units, active Netdata alarms, failed SSH attempts from outside the tunnel, ten or more failures inside it, bans, and unusually long freezes. A stale tunnel handshake alone is never a finding, because an idle device is normal.

### Test message (all channels)

`vpsmon-notify test` sends a purple **Test Message** with the text "Pipeline check, no action needed." to each channel.

## Cooldowns and recovery

Two mechanisms keep the channels quiet.

**Event cooldowns.** A one-off event has a key and a cooldown. Repeats inside the cooldown are not sent; they are counted. The next message that goes out shows a **Repeats** field ("N suppressed"). Typical cooldowns: admin login 30 minutes, agent session 6 hours, failed login and refused login 10 minutes for each of your own accounts and 10 minutes for all other names together (so a scan that tries many names makes one message, with a **Repeats** count), `sudo` and `su` failures and bans 5 minutes, changes to one area 5 minutes, long freeze 30 minutes. The records of old cooldowns are dropped after a week, and the file never holds more than 500.

**Names and addresses from outside.** A user name is chosen by whoever connects. The watcher only trusts the start of an SSH log line to say what happened, takes the source from the end of it, and shows every user name and address from outside as inline code (cut to 64 characters), so a name cannot pass as a link or formatting in your channel.

**Stateful problems.** Conditions that stay true (a service down, an unexpected listener, a stuck freeze, a Netdata alarm) are tracked in `/var/lib/vpsmon/state.json`:

- The problem is announced **once** when it appears.
- It is announced again when its **severity changes**, and as a reminder (with "(Ongoing)" in the title) after the reminder interval: one hour for security problems, 15 minutes for a stuck freeze, six hours by default for others.
- When the condition clears, a green **recovery message** is sent with a **Duration** field, for example how long a service was down. A recovery is only sent for a problem that was actually announced.

Deleting `state.json` is safe. Open problems are announced once more, and no recovery is sent for problems that were open at the time.

## Late messages

A message that cannot be delivered, for example during a network outage or because the server restarts while it is being sent, is not lost:

- **One-off messages** (logins, bans, file changes, the boot notice, the digest) and Netdata alarms are kept in `/var/lib/vpsmon/undelivered.json`. The health check tries again every five minutes, oldest first, so this needs the `health` component. A message whose sender was stopped halfway waits five minutes first, because it could still be on its way. A late message has "(Late)" in its title, and its description starts with the time (UTC) at which the event happened.
- **Other stateful problems** are not kept: the next check announces a problem that is still there.

At most 50 messages are kept, for at most two days. A message that Discord refuses, for example because the webhook was deleted, is dropped.

## Example embeds, in words

- **Unexpected SSH Login:** a red embed titled with a rotating light, the description says the account logged in with the authentication method used, and two fields name the user and the source address. It is sent immediately, with no cooldown.
- **Admin Login:** a blue embed with one field, the user. A second login within 30 minutes sends nothing.
- **SSH Config Changed:** an amber embed. The description is a bullet list such as the path of the drop-in followed by "(modified)". Fields name who made the change and with which tool.
- **Security Service Down:** a red embed naming the service, with the description "A protection layer is not running." When the service returns, a green embed says it is running again and shows how long it was down.
- **Daily Digest:** a green embed reading "All normal." above a grid of short facts, three per row, or an amber one that starts with **Needs Attention** and a bullet list of findings.
- **Test Message:** a purple embed with the text "Pipeline check, no action needed."
