# Rebuild or migrate to another host

The baseline is built so that the system can be recreated from code. What cannot be recreated from code is your data and your secrets. This page separates the three, then walks through a rebuild or a move to a new server.

## What is code, what is data, what is secret

| Layer | Source of truth | How you get it back |
|---|---|---|
| **Code**: the OS hardening and monitoring | The collection at your pinned commit, plus your `requirements.yml` | Install the same pin and run the playbooks on a fresh Ubuntu server. |
| **Configuration**: your choices | Your `host_vars.yml` (public keys, tunnel peers, services, switches) | Keep it in a private place you back up. It contains no secret values, but it does contain account names, addresses and keys of yours, so keep it out of public repositories. |
| **Provider-side settings** | Done by hand: network firewall, alerts, snapshots, rescue mode | Write them down; the collection cannot restore them. |
| **Data**: your workload's state | Your own independent, encrypted, off-site backups | Restore onto the rebuilt server. The baseline does not back anything up. |
| **Secrets** | A password manager and root-only files, never the repository | Re-issue or restore; rotate on a migration. |

Not part of the move: local history that only has value on the old host (the audit log under `/var/log/audit`, the sysstat history, `/var/log/vpsmon`, the open-problem state in `/var/lib/vpsmon`). Copy it if you want the history, but a fresh start is normal.

### The secrets, one by one

| Secret | Where it lives | On a rebuild |
|---|---|---|
| Server WireGuard private key | `/etc/wireguard/wg0.conf` (root, `0600`), generated on the host | A new host creates a new key. Update the server public key on every device. Or copy the old file to the new host before the first run: an existing configuration is never rewritten, so the old key stays and only the endpoint changes. Move it over a secure channel, and copy `wg0.pub` with it (only the creation path writes that file). |
| Device WireGuard private keys and preshared keys | On the devices (and the `psk_file` files on the controller) | Reuse the same files; nothing changes unless you rotate. |
| SSH private keys | On your devices | Unchanged; only public keys are in your variables. |
| Administrator password | Your head or password manager | Set it again with `passwd`. |
| Discord webhook URLs | `monitoring_agent_webhooks_file` on the controller, copied to `/etc/vpsmon/webhooks.env` | Reuse or rotate. |
| Heartbeat ping URL | `monitoring_agent_heartbeat_url_file`, copied to `/etc/vpsmon/heartbeat.url` | Create a **new** check for the new host (see below), or reuse the URL only after the old host is gone. |

## Rebuild on the same provider or a new one

1. **Provision** a fresh Ubuntu server. Confirm that console access works, and take the provider's baseline snapshot if offered.
2. **Prepare it** as in [Prerequisites](../getting-started/prerequisites.md): the packages the collection expects, Ansible, and git.
3. **Install the same pin** from your `requirements.yml` ([Install the collection](../getting-started/install-the-collection.md)). To change versions during a move, do it as a separate step afterwards, not at the same time.
4. **Bring your variables and secret files** to `/opt/secure-vps` (modes `0600`, directory `0700`). Adjust only what differs on the new host: the primary interface name (`secure_vps_primary_iface`) and, if you use remote mode, the inventory address.
5. **Provide the tunnel peers.** `wireguard_bootstrap_peers` must list your devices, because the new host has no tunnel configuration yet (unless you copied the old one).
6. **Run the baseline** as in [First run](../getting-started/first-run.md): preview, apply, confirm through the tunnel (it asks for the administrator password), run again until `changed=0`. Test the tunnel before closing public SSH.
7. **Run the monitoring playbook** and send a test: `sudo vpsmon-notify test`.
8. **Verify** and reboot, then verify again.
9. **Restore your data** from your own backups, start your services, and test locally through the tunnel. Declare the services as in [Add a service](add-a-service.md) and rerun both playbooks.

### If SSH warns that the host identification has changed

The new server has a new SSH host key at the same tunnel address, so your device refuses to connect. After a rebuild that is expected. Remove the old entry on your device:

```bash
ssh-keygen -R 10.0.0.1
```

Then connect again and compare the fingerprint with the one at the console, as in [Connect through the tunnel](connect-through-the-tunnel.md#connect). If you did not rebuild the server, do not connect: find out why the key changed.

## Migrating: cut over from the old host

1. Lower DNS TTLs for your records some time ahead, if you use DNS names.
2. When the new host is verified and the data is restored, switch the records (or the addresses your users connect to) to the new server.
3. **Update the WireGuard endpoint** on every device to the new address. If the server key changed, update the server public key too.
4. If the monitoring channels are shared, remember that messages never contain a host name or address, so two servers sending to the same channels cannot be told apart. Use separate webhooks and a separate heartbeat check for the new host.
5. Keep the old server for a rollback period. Then wipe it securely at the provider, cancel it, and delete its heartbeat check and webhooks.

## If the old host may have been compromised

Do not copy configuration files from it except what you can read and trust (your variables, public keys). Rotate everything the server could have seen: device and server WireGuard keys and preshared keys, webhook URLs, the heartbeat URL, the administrator password and any workload credentials. See the limits in [Use the agent kill switch](use-the-agent-kill-switch.md).
