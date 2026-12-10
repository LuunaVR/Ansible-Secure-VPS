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
accounts_agent_user: agent
accounts_admin_pubkey: "ssh-ed25519 AAAA... admin-key"
accounts_agent_pubkey: "ssh-ed25519 AAAA... agent-key"
accounts_key_from: "10.0.0.2"
accounts_agent_passwordless_sudo: false
```

- Put **public key lines only** in the variables. A private key never belongs here.
- The keys are written to root-owned files, `/etc/ssh/authorized_keys/<user>`, and sshd reads keys from there only. After the run, a key in someone's `~/.ssh/authorized_keys` no longer works.
- `accounts_key_from` adds `from="..."` to both keys, so they only work from your tunnel address. This is the strongest setting, but it also means the keys do not work over the public address. If you have several devices, use an OpenSSH pattern list such as `10.0.0.2,10.0.0.3`. An empty string removes the restriction.
- Only members of the SSH login group (`ssh-users`) can log in. Any other account on the image, for example the default one your provider created, can no longer start new SSH sessions once the baseline has run.
- `accounts_agent_passwordless_sudo: true` gives the `agent` account permanent passwordless sudo. It is a deliberate, accepted risk; leave it `false` unless you need it. The [kill switch](../how-to/use-the-agent-kill-switch.md) exists for that case.

> **Note:** The collection creates the administrator account without a password. Sudo asks for one, so you set it yourself after the first run (see [First run](first-run.md)).

## 3. The tunnel

```yaml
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
- `address` is the device's address inside the tunnel, always a `/32`. The server takes the `.1` address of the subnet (a `/24` is assumed).
- `psk_file` is optional. It names a file on the controller that holds a preshared key (create one with `wg genpsk`). Its content is never logged. Use an absolute path.
- **The first run on a fresh host needs at least one peer** so the tunnel configuration can be created; without it the run stops with an explicit message. If `/etc/wireguard/wg0.conf` already exists, it is never rewritten (so keys cannot change by accident) and `wireguard_bootstrap_peers` is not needed. Later changes to this list do not touch an existing configuration; see [Add or replace a WireGuard device](../how-to/add-or-replace-a-wireguard-device.md).
- The server's own key pair is generated on the server. Its public key is kept in `/etc/wireguard/wg0.pub` for you to put into each device.

## 4. Host details and optional features

```yaml
secure_vps_primary_iface: eth0
secure_vps_dns_dot_enabled: false
secure_vps_netdata_enabled: false
secure_vps_services: []
```

- `secure_vps_primary_iface` is the interface name as netplan names it. It only matters for encrypted DNS.
- `secure_vps_dns_dot_enabled` turns on strict DNS-over-TLS. Enable it only once you know outbound TCP 853 works and you have console access.
- `secure_vps_netdata_enabled` installs a local-only Netdata, reachable through the tunnel at port 19999, and opens that port on the tunnel interface only.
- `secure_vps_services` declares what your host runs; see [Add a service](../how-to/add-a-service.md). Leave it empty for now.

## 5. Monitoring and secret files

```yaml
monitoring_agent_components: [security, boot, digest, heartbeat]
monitoring_agent_webhooks_file: /opt/secure-vps/secrets/webhooks.env
monitoring_agent_heartbeat_url_file: /opt/secure-vps/secrets/heartbeat.url
monitoring_agent_agent_users: [agent]
monitoring_agent_allowed_sources: ["10.0.0.2"]
verify_baseline_expect_monitoring: true
```

- `monitoring_agent_webhooks_file` points to a controller-side file with one `NAME=URL` line per channel:

  ```text
  VPS_UPTIME=https://example.com/webhook/uptime
  VPS_SYSTEM=https://example.com/webhook/system
  VPS_SECURITY=https://example.com/webhook/security
  VPS_DIGEST=https://example.com/webhook/digest
  ```

  Replace the placeholders with the webhook URLs you create (see [Next steps](next-steps.md)). Lines starting with `#` are ignored.
- `monitoring_agent_heartbeat_url_file` points to a file containing only the ping URL of your external check. It must start with `https://`.
- Both are copied to the server, root-only (mode `0600`), and never logged or put on a command line. Leave a variable empty to leave an already installed file alone.
- `monitoring_agent_agent_users` and `monitoring_agent_allowed_sources` tell the security watcher which accounts and sources are normal. Without `agent` in the list, an `agent` login is reported as an **unexpected** (critical) SSH login.
- `verify_baseline_expect_monitoring: true` makes the verification check the monitoring units as well. Set it once you apply the monitoring playbook.

Create the secrets directory and files with tight permissions:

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

> **Note:** If your controller is not the server (remote mode), the secret files and the variables live on the controller and Ansible copies the secrets to the server for you.

Next: [First run](first-run.md).
