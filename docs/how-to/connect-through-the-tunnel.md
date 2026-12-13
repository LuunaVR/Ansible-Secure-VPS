# Connect through the tunnel

Administrative access to the server goes through a private WireGuard tunnel. This page covers the client side and what to check when it does not connect.

## Set up the tunnel on your device

You need three things from the server side: its public endpoint, the server's tunnel public key and (if you use one) the preshared key.

- Endpoint: the server's public address and the WireGuard port, for example `203.0.113.10:51820`.
- Server public key: shown by `sudo secure-vps-access status` on the server, or the content of `/etc/wireguard/wg0.pub` (it is a public key, safe to read out and copy).
- Preshared key: the file you named in `psk_file` for this device.

Create a tunnel in the WireGuard app so the device generates its own private key, or write the configuration by hand:

```ini
[Interface]
PrivateKey = <generated on this device>
Address = 10.0.0.2/32

[Peer]
PublicKey = <server public key>
PresharedKey = <preshared key, if you configured one>
Endpoint = 203.0.113.10:51820
AllowedIPs = 10.0.0.1/32
PersistentKeepalive = 25
```

`AllowedIPs` lists only the server's tunnel address, so only administration traffic uses the tunnel and the rest of your traffic is unaffected. The `Address` must be the one you declared for this device. Delete any temporary configuration file or QR code after importing it.

Activate the tunnel. Then, on the server, `sudo wg show` lists your peer with a recent `latest handshake`.

## Connect

```bash
ssh admin@10.0.0.1
```

The first time, SSH shows the server's host key fingerprint. Compare it with the one the server reports at the console before you accept:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Administrative tasks need sudo and the administrator's password:

```bash
sudo -v
```

For a shorter command, add an entry to your SSH configuration:

```text
Host vps
    HostName 10.0.0.1
    User admin
    IdentityFile ~/.ssh/id_ed25519
```

Then `ssh vps` is enough. If you enabled Netdata, its dashboard is at `http://10.0.0.1:19999` while the tunnel is up.

## If it does not connect

| Symptom | Check |
|---|---|
| The app says active but there is no handshake | Is UDP blocked on your current network? Try another network such as a phone hotspot. Is UDP 51820 allowed in the provider's network firewall, if there is one? Is the endpoint address and port right? |
| Handshake, but SSH times out | On the server, `sudo ufw status` should show `22/tcp on wg0`. Is `AllowedIPs` on the device exactly `10.0.0.1/32` and is the tunnel really active? |
| Handshake, SSH answers but refuses your key | Your key must be in `/etc/ssh/authorized_keys/admin` on the server. If the key line starts with `from="..."`, that address must be your device's tunnel address. The account must be in the `ssh-users` group. |
| SSH refuses with "too many authentication failures" | Your agent offers many keys; use `ssh -o IdentitiesOnly=yes -i <key> admin@10.0.0.1`. |
| Server side down | At the provider console, log in as the administrator, run `sudo systemctl restart wg-quick@wg0`, then `sudo wg show`. |
| Everything unreachable | See [Recover from a lockout](recover-from-a-lockout.md). |

On the server, these show the effective SSH rules that apply to you:

```bash
sudo sshd -T | grep -E '^(allowgroups|authorizedkeysfile|authenticationmethods|permitrootlogin)'
id admin
ls -l /etc/ssh/authorized_keys/
```

fail2ban never bans the tunnel network, so repeated failures from your tunnel address will not lock you out by themselves.

!!! warning "Public SSH is closed on purpose"
    If you ever re-open it for an emergency, open UFW first and then the provider panel, and close both again afterwards.
