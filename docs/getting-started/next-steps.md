# Next steps

Your host now has the baseline. Three things are left to make it useful: turn on notifications, add your workload, and plan how you will update.

## 1. Set up notifications

The monitoring agent sends Discord messages to up to four channels and pings an external check so you notice when the whole server goes silent. Do the manual parts first, then apply the playbook.

### Create the Discord webhooks

1. In your Discord server, create four text channels, for example `uptime`, `system`, `security` and `digest`. See [Notifications](../reference/notifications.md) for what each one carries.
2. For each channel open **Channel settings**, **Integrations**, **Webhooks**, create a webhook, give it a clear name (the message shows the webhook's own name and avatar), and copy its URL.
3. Put the four URLs in the controller-side file named by `monitoring_agent_webhooks_file`:

   ```text
   VPS_UPTIME=https://example.com/webhook/uptime
   VPS_SYSTEM=https://example.com/webhook/system
   VPS_SECURITY=https://example.com/webhook/security
   VPS_DIGEST=https://example.com/webhook/digest
   ```

   Use your real URLs instead of these placeholders. The file must be mode `0600`, outside any repository.

!!! warning "A webhook URL is a secret"
    Anyone who has it can post to your channel. Never put it on a command line or in a tracked file.

### Create a heartbeat check

If the server is completely down, nothing on it can send a message. The heartbeat covers that: the server requests a URL every minute, and an external service alerts you when the requests stop. No port is opened.

1. Create a check at a dead-man's-switch service such as Healthchecks.io (a free tier exists). Use a period of about two minutes and a grace time of about three, which alerts after roughly five minutes of silence and tolerates a normal reboot.
2. Connect the check to your **uptime** channel through the service's own Discord integration. The silence alert comes from the external service, not from the server.
3. Copy the check's ping URL and put it, and nothing else, in the file named by `monitoring_agent_heartbeat_url_file`. It must start with `https://`:

   ```text
   https://example.com/ping/your-check-id
   ```

The heartbeat timer (`vpsmon-heartbeat.timer`) does nothing until that file exists on the host.

### Apply the monitoring playbook

Make sure the monitoring settings from [Configure](configure.md) are in your variables, then:

```bash
sudo -i
```

In the root shell:

```bash
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.monitoring -e @host_vars.yml --check
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.monitoring -e @host_vars.yml
```

Then send a labelled test message to every channel:

```bash
sudo vpsmon-notify test
```

Each channel should show a purple **Test Message**. A `401` or `404` in the error means the webhook is wrong, deleted or regenerated. More in [Operate notifications](../how-to/operate-notifications.md).

To also run local-only Netdata, set `secure_vps_netdata_enabled: true` and run the baseline (it opens port 19999 on the tunnel interface only) and then the monitoring playbook. The dashboard is at `http://10.0.0.1:19999` through the tunnel.

Finally, verify the monitoring layer with `verify_baseline_expect_monitoring: true` in your variables (see [Verify and reboot](verify-and-reboot.md)).

## 2. Add your workload

The baseline is workload-agnostic. You declare what your host runs in `secure_vps_services`; each entry gets a firewall rule and becomes an expected listener for the security watcher:

```yaml
secure_vps_services:
  - {id: web, protocol: tcp, port: 443, exposure: public}
```

Then run the baseline and the monitoring playbook again. The full procedure, including how to bind services so the watcher is not surprised, is in [Add a service](../how-to/add-a-service.md).

## 3. Plan your updates

You stay on the pinned commit until you decide to move. To update, change the `version` in `requirements.yml` to the commit of a newer release, reinstall, preview with `--check`, apply, and verify. The steps, including taking a snapshot first, are in [Keep the baseline up to date](../how-to/keep-the-baseline-up-to-date.md).

## Good habits

- Keep your variables file and secret files backed up somewhere safe. They are what rebuilds the host; see [Rebuild or migrate to another host](../how-to/rebuild-or-migrate-to-another-host.md).
- A change made by hand is recorded in your variables the same day, otherwise the next run will quietly undo it.
- Rehearse [Recover from a lockout](../how-to/recover-from-a-lockout.md) once while nothing is wrong.
