# Configure

Everything about your host goes into one variables file. The repository only ever contains placeholders; your real file stays on your controller and out of version control.

## 1. Start from the example

Copy [`examples/host_vars.yml`](https://github.com/LuunaVR/Ansible-Secure-VPS/blob/main/examples/host_vars.yml) (a copy also sits inside the installed collection under `collections/ansible_collections/luunavr/secure_vps/examples/`) into your working directory:

```bash
cd /opt/secure-vps
cp collections/ansible_collections/luunavr/secure_vps/examples/host_vars.yml host_vars.yml
chmod 0600 host_vars.yml
```

An [example inventory](https://github.com/LuunaVR/Ansible-Secure-VPS/blob/main/examples/inventory.yml) is there for remote-controller mode. In local mode you do not need one: you pass `-i 'localhost,' -c local` on the command line.

Every variable, with its type, default and description, is in the [variables reference](../reference/variables.md). This page covers the ones you must decide on.

## 2. Accounts and keys

```yaml
secure_vps_admin_user: admin
accounts_admin_pubkey: "ssh-ed25519 AAAA... admin-key"
accounts_key_from: "10.0.0.2"
```

- Put **public key lines only** in the variables. A private key never belongs here.
- **The administrator key is required on a fresh host.** The run stops before changing anything if it is missing, damaged (it is also checked with `ssh-keygen`) or an RSA key shorter than 2048 bits, because without it nobody could log in once the hardening is applied. On a host that already has a managed key file, leaving the variable empty keeps that key; it is never a way to start without one.
- The keys are written to root-owned files, `/etc/ssh/authorized_keys/<user>`, and sshd reads keys from there only. After the run, a key in someone's `~/.ssh/authorized_keys` no longer works.
- `accounts_key_from` adds `from="..."` to the keys, so they only work from your tunnel address. This is the strongest setting, but it also means the keys do not work over the public address. It is applied **only after you confirm the new access path** (see [First run](first-run.md)), so it can never lock out a path that was not proven. If you have several devices, use an OpenSSH pattern list such as `10.0.0.2,10.0.0.3`. An empty string removes the restriction. The run stops before it changes anything if sshd would refuse the list (an empty entry, or an address with a network size such as `10.0.0.2/24`) or if it allows none of your tunnel peers.
- Only members of the SSH login group (`ssh-users`) can log in. Any other account on the image, for example the default one your provider created, can no longer start new SSH sessions once the baseline has run.

!!! note
    The collection creates the administrator account without a password. Sudo asks for one, so `sudo secure-vps-access confirm` asks you to choose it when you confirm the cutover (see [First run](first-run.md)); nothing has to be prepared beforehand.

### The automation (`agent`) account is optional

It is off by default, and when it is off nothing agent-specific is created: no account, no key, no sudo rule and no kill switch, and the verification does not expect them. To use one:

```yaml
accounts_agent_enabled: true
accounts_agent_user: agent
accounts_agent_pubkey: "ssh-ed25519 AAAA... agent-key"
accounts_agent_passwordless_sudo: false
monitoring_agent_agent_users: [agent]
```

- `accounts_agent_passwordless_sudo: true` gives the account permanent passwordless sudo. It is a deliberate, accepted risk; leave it `false` unless you need it. The [kill switch](../how-to/use-the-agent-kill-switch.md) exists for that case.
- Without `agent` in `monitoring_agent_agent_users`, an `agent` login is reported as an **unexpected** (critical) SSH login.
- Turning `accounts_agent_enabled` off again revokes the account's access (key and sudo rule) but keeps the account and its files. Removing the account is a deliberate manual step.

## 3. The tunnel

```yaml
secure_vps_wireguard_manage: true
secure_vps_tunnel_iface: wg0
secure_vps_tunnel_subnet: 10.0.0.0/24
secure_vps_wireguard_port: 51820
wireguard_bootstrap_peers:
  - name: admin laptop
    public_key: "<public key generated on the laptop>"
    address: 10.0.0.2/32
    psk_file: /opt/secure-vps/secrets/laptop.psk
```

- Generate each device's key pair **on the device** (the WireGuard app does this for you, or `wg genkey | tee privatekey | wg pubkey > publickey`). Only the public key goes in the variables.
- `secure_vps_tunnel_subnet` must be a **private `/24` network address**, and no other interface of the host may already use it. The server takes the `.1` address. The run checks this, and the peers, before it changes anything. Pick an uncommon network: many home routers and VPN apps use the `10.0.x.x` range, which would clash with the tunnel on your device. The [setup page](../setup.md) picks one at random, and so do the examples on these pages. Once the tunnel exists, a run with a different network or a different `secure_vps_wireguard_port` stops before it changes anything, because the tunnel configuration is never rewritten.
- `address` is the device's address inside the tunnel, a `/32` between `.2` and `.254` of that network. Names are plain text, and addresses and public keys must be unique.
- `psk_file` is optional. It names a file on the controller that holds a preshared key (create one with `wg genpsk`). Its content is never logged. Use an absolute path.
- **The first run on a fresh host needs at least one peer** so the tunnel configuration can be created; without it the run stops before it changes anything. If `/etc/wireguard/wg0.conf` already exists, it is never rewritten (so keys cannot change by accident) and `wireguard_bootstrap_peers` is not needed. Later changes to this list do not touch an existing configuration; see [Add or replace a WireGuard device](../how-to/add-or-replace-a-wireguard-device.md).
- The server's own key pair is generated on the server. Its public key is kept in `/etc/wireguard/wg0.pub` for you to put into each device; `sudo secure-vps-access status` shows it.
- **No tunnel:** set `secure_vps_wireguard_manage: false` to keep SSH reachable from the internet instead. It stays key-only, the firewall rate limits it and fail2ban bans repeat offenders. Services cannot then be `tunnel-only`, and Netdata listens on loopback only. If you switch an existing tunnel off, also empty `accounts_key_from` (or set it to the address you will connect from) and allow TCP 22 in your provider's firewall, because the server closes the tunnel's port; the run stops when the key would still only work through the tunnel. Afterwards stop the old tunnel with `sudo systemctl disable --now wg-quick@wg0`; until then the verification reports its port as an unexpected listener.

## 4. Host details and optional features

```yaml
secure_vps_primary_iface: eth0
secure_vps_dns_dot_enabled: false
secure_vps_netdata_enabled: false
secure_vps_services: []
```

- `secure_vps_primary_iface` is the interface name as netplan names it. It only matters for encrypted DNS, and the run checks that the interface exists.
- `secure_vps_dns_dot_enabled` turns on strict DNS-over-TLS. Enable it only once you know outbound TCP 853 works and you have console access. `/etc/resolv.conf` must name only the local resolver, because programs would skip encrypted DNS otherwise; some provider images ship it with their own resolvers. The run then stops before it changes anything, and its message names the command that fixes it. After the change it checks that a name really resolves; if not, it stops and rolls its DNS change back to the previous resolvers. See [Recover DNS](../how-to/recover-dns.md#diagnose).
- `secure_vps_netdata_enabled` installs a local-only Netdata, reachable through the tunnel at port 19999, and opens that port on the tunnel interface only. The repository key must match the pinned fingerprint exactly; otherwise nothing is installed.
- `secure_vps_services` declares what your host runs; see [Add a service](../how-to/add-a-service.md). Leave it empty for now.

## 5. Monitoring and secret files

```yaml
monitoring_agent_components: [security, boot, digest, heartbeat, health]
monitoring_agent_webhooks_file: /opt/secure-vps/secrets/webhooks.env
monitoring_agent_heartbeat_url_file: /opt/secure-vps/secrets/heartbeat.url
monitoring_agent_allowed_sources: ["10.0.0.2"]
verify_baseline_expect_monitoring: true
```

- **Discord and the heartbeat are optional.** Leave `monitoring_agent_webhooks_file` and `monitoring_agent_heartbeat_url_file` out to add them later: the monitoring units still run, stay quiet (no crash, no repeated warning) and the verification shows `SKIP` for what is not configured yet. Once you add the files and run the monitoring playbook again, they work. A problem that was already there is then announced.
- `monitoring_agent_webhooks_file` points to a controller-side file with one `NAME=URL` line per channel:

  ```text
  VPS_UPTIME=https://example.com/webhook/uptime
  VPS_SYSTEM=https://example.com/webhook/system
  VPS_SECURITY=https://example.com/webhook/security
  VPS_DIGEST=https://example.com/webhook/digest
  ```

  Replace the placeholders with the webhook URLs you create (see [Next steps](next-steps.md)). Write each URL without quotes or spaces: the monitoring playbook stops at a line it could not use. Lines starting with `#` are ignored.
- `monitoring_agent_heartbeat_url_file` points to a file containing only the ping URL of your external check. It must start with `https://`.
- Both are copied to the server, root-only (mode `0600`), and never logged or put on a command line. Leave a variable empty to leave an already installed file alone.
- `monitoring_agent_allowed_sources` tells the security watcher which source addresses are normal for logins. The watcher classifies the administrator as expected automatically; accounts listed in `monitoring_agent_agent_users` (only relevant when you use the automation account) are expected too.
- `health` is the monitoring's own health check. It runs from its own timer and reports on the system channel when a monitoring service that should be running is not. It does not depend on the security watcher or the heartbeat.
- `verify_baseline_expect_monitoring: true` makes the verification check the monitoring units as well. Set it once you apply the monitoring playbook.

Create the secrets directory and files with tight permissions (skip the files you will add later):

```bash
install -d -m 0700 /opt/secure-vps/secrets
install -m 0600 /dev/null /opt/secure-vps/secrets/webhooks.env
install -m 0600 /dev/null /opt/secure-vps/secrets/heartbeat.url
```

Then fill them in with an editor. Never paste a secret on a command line: the audit log records command lines.

## 6. Sanity check

Before the first run, check that the file is valid YAML (PyYAML is installed with Ansible):

```bash
python3 -c 'import yaml,sys; yaml.safe_load(open("host_vars.yml")); print("ok")'
```

!!! note
    If your controller is not the server (remote mode), the secret files and the variables live on the controller and Ansible copies the secrets to the server for you. See [Prerequisites](prerequisites.md#the-controller) for the account the first run needs in that mode.

Next: [First run](first-run.md).
