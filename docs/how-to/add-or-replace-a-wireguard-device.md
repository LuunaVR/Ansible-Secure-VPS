# Add or replace a WireGuard device

The baseline creates the tunnel configuration once, on the first run, and never rewrites it afterwards (so keys cannot change by accident). Adding, rotating or removing a device later is therefore done on the server, and then recorded in your variables so a rebuild produces the same tunnel.

## Add a device

1. **Generate the keys on the new device.** Create a tunnel in the WireGuard app so the private key is generated there, or generate a key pair on a trusted machine. The private key never goes to the server.
2. **Pick the next free tunnel address**, for example `10.0.0.3` for the second device (the first used `10.0.0.2`).
3. **Create a preshared key** for this device on a trusted machine, and deliver it to the device securely:

   ```bash
   wg genpsk
   ```

4. **Add a peer block on the server** at the end of `/etc/wireguard/wg0.conf` (edit it as root):

   ```ini
   # peer: second device
   [Peer]
   PublicKey = <public key of the new device>
   PresharedKey = <preshared key>
   AllowedIPs = 10.0.0.3/32
   ```

5. **Apply it without dropping the other peers:**

   ```bash
   sudo bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'
   ```

6. **Configure the device** as described in [Connect through the tunnel](connect-through-the-tunnel.md), with its own address (`10.0.0.3/32`).
7. **Check the handshake** on the server:

   ```bash
   sudo wg show
   ```

8. **Allow its SSH key.** If your keys are restricted with `accounts_key_from`, the administrator key only works from the addresses listed there. For a second device, make it a pattern list in your variables, for example `accounts_key_from: "10.0.0.2,10.0.0.3"`, and run the baseline again. Or use a separate key per device.
9. **Record it in your variables.** Add the device to `wireguard_bootstrap_peers` (public key only, plus the `psk_file` path of the preshared key). The list only matters when the configuration does not exist yet, but it is what a rebuild uses:

   ```yaml
   wireguard_bootstrap_peers:
     - name: admin laptop
       public_key: "<public key of the laptop>"
       address: 10.0.0.2/32
     - name: second device
       public_key: "<public key of the new device>"
       address: 10.0.0.3/32
       psk_file: /opt/secure-vps/secrets/second-device.psk
   ```

   To show the device by name in the daily digest, add it to `monitoring_agent_peer_names`, keyed by the last octet of its address, and run the monitoring playbook:

   ```yaml
   monitoring_agent_peer_names:
     "2": admin laptop
     "3": second device
   ```

!!! note
    Editing `/etc/wireguard/` is audited. Expect a **WireGuard Config Changed** message in the security channel. That is the watcher working. To keep planned maintenance quiet, see [Operate notifications](operate-notifications.md#pause-the-watchers-for-maintenance).

## Remove a device

1. Delete its `[Peer]` block from `/etc/wireguard/wg0.conf`.
2. Apply: `sudo bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'`.
3. Remove the tunnel from the device, and remove its entry from `wireguard_bootstrap_peers` and, if used, `accounts_key_from`.

## Replace or rotate a device

Remove the old peer and add a new one with new keys (a new preshared key too). A lost or stolen device should be removed at once, before you set up its replacement.

## Replace the server's own key

The server key is created once and kept in `/etc/wireguard/wg0.conf`; its public half is in `/etc/wireguard/wg0.pub`. To rotate it, move the configuration aside and run the baseline again with `wireguard_bootstrap_peers` filled in (all your devices, with their `psk_file` paths): the role creates a fresh key and configuration. Then restart the interface so it uses the new key, and update the server public key on **every** device. Do this from the console or an existing session, because the tunnel is down until the devices are updated.

```bash
sudo mv /etc/wireguard/wg0.conf /etc/wireguard/wg0.conf.old
sudo mv /etc/wireguard/wg0.pub /etc/wireguard/wg0.pub.old
# run the baseline playbook here
sudo systemctl restart wg-quick@wg0
sudo cat /etc/wireguard/wg0.pub
```

Delete the old files once everything works.

## If a device does not connect

See the table in [Connect through the tunnel](connect-through-the-tunnel.md). On the server, `sudo wg show` is the first place to look: a peer without a `latest handshake` never reached the server (key, endpoint, UDP blocked), while a peer with a handshake but no SSH is a firewall, key or `from=` problem.
