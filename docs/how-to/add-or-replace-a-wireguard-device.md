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

8. **Record it in your variables.** Add the device to `wireguard_bootstrap_peers` (public key only, plus the `psk_file` path of the preshared key). The list only matters when the configuration does not exist yet, but it is what a rebuild uses:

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

9. **Allow it to log in.** The baseline manages one administrator with one SSH key, so every device uses the same key pair; a second key you add to the key file by hand is removed by the next baseline run, unless `accounts_admin_pubkey` is empty.
    - If the key is restricted with `accounts_key_from`, add the new address, for example `accounts_key_from: "10.0.0.2,10.0.0.3"`, and run the baseline again.
    - If you set `monitoring_agent_allowed_sources`, add the address there too and run the monitoring playbook. Otherwise every login from this device is reported as a critical **Unexpected SSH Login**.

!!! note
    Editing `/etc/wireguard/` is audited. Expect a **WireGuard Config Changed** message in the security channel. That is the watcher working. To keep planned maintenance quiet, see [Operate notifications](operate-notifications.md#pause-the-watchers-for-maintenance).

## Remove a device

1. Delete its `[Peer]` block from `/etc/wireguard/wg0.conf`.
2. Apply: `sudo bash -c 'wg syncconf wg0 <(wg-quick strip wg0)'`.
3. Remove the tunnel from the device, and remove its entry from `wireguard_bootstrap_peers` and, if used, `accounts_key_from` and `monitoring_agent_allowed_sources`. Then run the baseline and the monitoring playbook.

## Replace or rotate a device

Remove the old peer and add a new one with new keys (a new preshared key too). A lost or stolen device should be removed at once, before you set up its replacement. If it held the administrator's SSH key, [replace that key](#replace-the-administrators-ssh-key) too.

## Replace the administrator's SSH key

The old key stops working as soon as the baseline has written the new one, and the automatic rollback does not cover keys. So keep an SSH session open until the new key works.

1. Create the new key pair on your device:

    ```bash
    ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_new
    ```

2. On the server, put the content of `id_ed25519_new.pub` into `accounts_admin_pubkey` in your variables and run the baseline.
3. In a new terminal on your device, log in with the new key:

    ```bash
    ssh -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519_new admin@10.0.0.1
    ```

4. If that fails, put the old public key back into the variable in the open session and run the baseline again.
5. When it works, copy the new key pair to your other devices and delete the old one.

## Replace the server's own key

The server key is created once and kept in `/etc/wireguard/wg0.conf`; its public half is in `/etc/wireguard/wg0.pub`. To rotate it, move the configuration aside and run the baseline again with `wireguard_bootstrap_peers` filled in (all your devices, with their `psk_file` paths): the role creates a fresh key and configuration. The tunnel keeps using the old key until you restart it.

Have the provider console open: the restart ends the tunnel, and every SSH session through it, until your devices have the new key.

1. Move the old files aside:

    ```bash
    sudo mv /etc/wireguard/wg0.conf /etc/wireguard/wg0.conf.old
    sudo mv /etc/wireguard/wg0.pub /etc/wireguard/wg0.pub.old
    ```

2. Run the baseline playbook.
3. Show the new public key and copy it to your device **before** you go on:

    ```bash
    sudo cat /etc/wireguard/wg0.pub
    ```

4. Restart the tunnel. Your session stops answering now:

    ```bash
    sudo systemctl restart wg-quick@wg0
    ```

5. Put the new key into the tunnel on **every** device and connect again.

Delete the old files once everything works.

## If a device does not connect

See the table in [Connect through the tunnel](connect-through-the-tunnel.md). On the server, `sudo wg show` is the first place to look: a peer without a `latest handshake` never reached the server (key, endpoint, UDP blocked), while a peer with a handshake but no SSH is a firewall, key or `from=` problem.
