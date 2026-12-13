# Operate notifications

Day-to-day handling of the monitoring agent: test it, rotate a webhook, and find out why a channel went quiet. What each message means is in the [Notifications reference](../reference/notifications.md).

All `vpsmon-*` commands live in `/usr/local/sbin` and need root, because they read root-only files.

## The four channels

| Channel | Webhook name in the file | What it is for |
|---|---|---|
| uptime | `VPS_UPTIME` | "Is the server up?" The boot notice **Back Online**. The external heartbeat service reports its silence alerts here too, through its own Discord integration. |
| system | `VPS_SYSTEM` | Server health: boot and unexpected reboots, a stopped monitoring service, filesystem freeze alerts (QEMU/KVM only), Netdata alarms. |
| security | `VPS_SECURITY` | Who got in or tried to, and what changed: SSH logins and failures, `sudo` and `su` use, bans, changes to watched files, listener and service changes, kill switch use. |
| digest | `VPS_DIGEST` | One summary a day with the key numbers and a short list of what needs attention. |

A quiet channel is normal. A noisy channel gets muted and then fails silently, so the agent is built to send little: repeated events are held back by cooldowns and one message is sent per event.

## Add Discord or the heartbeat later

Neither is required. To add them after the first run, create the files as described in [Configure](../getting-started/configure.md#5-monitoring-and-secret-files), point `monitoring_agent_webhooks_file` and `monitoring_agent_heartbeat_url_file` at them, and run the monitoring playbook again. Until then the monitors stay quiet (no crash, no repeated warning) and the verification shows `SKIP`. Run `sudo vpsmon-notify test` afterwards to check each channel.

## Test the pipeline

```bash
sudo vpsmon-notify test
```

This sends a clearly labelled purple **Test Message** ("Pipeline check, no action needed.") to every channel. The command exits with an error if any channel could not be reached, and prints which one and the HTTP status.

To send the daily digest right now instead of waiting for 14:00 UTC:

```bash
sudo vpsmon-digest
```

## A channel stopped receiving messages

Work through these in order:

1. **Are the units running?**

   ```bash
   systemctl status vpsmon-security
   systemctl list-timers 'vpsmon-*'
   ```

   The security watcher and, if enabled, the freeze monitor are services; the digest and the heartbeat are timers; the boot notice runs once per boot.
2. **What do the logs say?**

   ```bash
   journalctl -u vpsmon-security --since -1h
   journalctl -u vpsmon-digest -u vpsmon-heartbeat --since -1d
   ```

3. **Can it deliver?**

   ```bash
   sudo vpsmon-notify test
   ```

   - `delivery to <channel> failed (status 401)` or `404` means the webhook was deleted or regenerated in Discord. Replace it (next section).
   - `no webhook configured for channel <channel>` means the line is missing from `/etc/vpsmon/webhooks.env`.
   - `status -1` means the server could not reach Discord at all: check outbound HTTPS and DNS (see [Recover DNS](recover-dns.md) if you use strict encrypted DNS).
   - `status 429` is rate limiting; the agent waits and retries on its own.
4. **Is the event really expected?** Repeats of the same event inside its cooldown are suppressed on purpose (the next message says how many were held back), and a problem that is already open is not announced again until it escalates or its reminder interval passes. See [Cooldowns and recovery](../reference/notifications.md#cooldowns-and-recovery).
5. **Is the whole server down?** Nothing on the server can send in that case. The external heartbeat check is what alerts you, from outside.

The open problems and cooldowns are kept in `/var/lib/vpsmon/state.json` (root only). Deleting it is safe: open problems are announced once more, and no recovery message is sent for problems that were open.

## Rotate a webhook

1. In Discord, create a **new** webhook for the channel (Channel settings, Integrations, Webhooks) and copy its URL.
2. Replace the line in the controller-side file named by `monitoring_agent_webhooks_file`, and keep the file mode `0600`.
3. Apply the monitoring playbook; it copies the file to `/etc/vpsmon/webhooks.env` (root, `0600`) without logging the content:

   ```bash
   sudo -i
   cd /opt/secure-vps
   export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
   ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.monitoring -e @host_vars.yml
   ```

4. Test: `sudo vpsmon-notify test`. No service restart is needed; the file is read every time a message is sent.
5. Only after the test works, delete the **old** webhook in Discord.

!!! warning "Never put a webhook URL on a command line"
    Or in a tracked file. The audit log records command lines, and a URL is a secret. The tools read it from files only.

## Rotate the heartbeat URL

Create a new check (or regenerate the URL) at your heartbeat service, put the new URL in the file named by `monitoring_agent_heartbeat_url_file`, and apply the monitoring playbook. The timer picks it up on the next minute. Delete the old check afterwards.

## Pause the watchers for maintenance

File changes made by your own maintenance are reported by the security watcher. To keep a maintenance window quiet, stop the watcher, do the work, and start it again:

```bash
sudo systemctl stop vpsmon-security
# ... maintenance ...
sudo systemctl start vpsmon-security
```

Events that happen while it is stopped are not reported afterwards: the watcher starts reading the audit log from its end. The same applies to `vpsmon-freeze` if you use it.

`monitoring_agent_start_watchers: false` is the variable-level counterpart: the monitoring role then neither starts nor restarts the two watchers when you apply it, so applying a change does not generate a burst of reports. It does not stop a watcher that is already running. Set it back to `true` and apply the monitoring playbook again afterwards, otherwise a stopped watcher stays stopped. The digest, the boot notice and the heartbeat are not affected.

## Send a message by hand

The same command is used by Netdata's alarm bridge. It is useful for tests, and it accepts values as arguments, so never use it for anything secret:

```bash
sudo vpsmon-notify send --channel system --severity info --title "Maintenance Started" --desc "Planned work"
```

Channels are `uptime`, `system`, `security`, `digest`; severities are `test`, `info`, `ok`, `warning`, `critical`.
