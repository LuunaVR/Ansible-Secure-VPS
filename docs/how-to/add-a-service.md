# Add a service

The baseline does not install or start your workload. It gives your workload a firewall rule and tells the security watcher that its listener is expected. You declare the service in `secure_vps_services` and run two playbooks.

## 1. Declare it

Add an entry to `secure_vps_services` in your variables:

```yaml
secure_vps_services:
  - {id: web, protocol: tcp, port: 443, exposure: public}
  - {id: dashboard, protocol: tcp, port: 80, exposure: tunnel-only}
  - {id: resolver, protocol: udp, port: 53, exposure: local}
```

| Field | Meaning |
|---|---|
| `id` | Short unique name: lowercase letters, digits, hyphen and underscore, starting with a letter or digit. It appears in the firewall rule comment. |
| `protocol` | `tcp` (default) or `udp`. |
| `port` | 1 to 65535. |
| `exposure` | `public` (open to everyone), `tunnel-only` (the default; reachable only through the tunnel) or `local` (loopback only, no rule needed). |

An invalid entry stops the play with a message naming the entry and the allowed values; no firewall rule is added until the list is valid.

## 2. Apply

The firewall comes from the baseline, and the list of expected listeners comes from the monitoring role, so run both, in this order:

```bash
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml --check
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.monitoring -e @host_vars.yml
```

The baseline adds one rule per service, each only when its exact command is absent:

| Exposure | Rule added |
|---|---|
| `public` | `ufw allow 443/tcp comment 'web'` |
| `tunnel-only` | `ufw allow in on wg0 to any port 80 proto tcp comment 'dashboard via tunnel'` |
| `local` | none |

If your provider has a network firewall, open public ports there as well. To open a port, do UFW first and then the provider; to close one, the provider first and then UFW.

## 3. What the security watcher expects

The monitoring role writes the expected listeners into `/etc/vpsmon/security.json` and restarts the watchers. Every minute the watcher compares the sockets that are actually listening with the list:

- **Public listeners:** SSH (`tcp:22`, which sshd binds on every address and the firewall limits to the tunnel), WireGuard (`udp:51820`) and every `public` service. Anything else reachable from outside the tunnel network and not on loopback raises a critical **Unexpected Public Listener** message.
- **Tunnel listeners:** SSH, Netdata's port if enabled, and every `tunnel-only` service. Anything else bound to a tunnel address raises a warning.

So bind each service to the address that matches how you declared it:

- `public`: listen on the public address (or all addresses).
- `tunnel-only`: listen on the **tunnel** address, `10.0.0.1`, not on all addresses. A service on `0.0.0.0` counts as public to the watcher and would raise a critical message even though the firewall blocks it.
- `local`: listen on `127.0.0.1` or `::1`.

Because the list is rendered from your variables, rerunning the monitoring playbook after every change to `secure_vps_services` is required. Otherwise your own new service is reported as unexpected.

To also be told when the service itself stops, add its systemd unit to `monitoring_agent_watched_services`. The default is `auditd`, `fail2ban`, `ufw` and `ssh.socket`, and a list you set replaces the default, so keep those:

```yaml
monitoring_agent_watched_services: [auditd, fail2ban, ufw, ssh.socket, myapp.service]
```

A stopped watched service raises a critical **Security Service Down** message.

## 4. Verify

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.verify -e @host_vars.yml
```

The verification knows the baseline only: it expects SSH and WireGuard as the only public listeners and no public allow rule except WireGuard. A `public` service therefore makes two checks fail by design (`no public allow rules except WireGuard`, `only expected public listeners`). Make sure those are the only failures and that they name exactly the ports you declared. Tunnel-only services pass when they listen on the tunnel address. To only report and not fail the play, add `-e verify_baseline_fail_on_failure=false`.

Then test from outside: a public port answers, and a tunnel-only port times out from the public side and answers through the tunnel.

## Remove a service

The baseline never removes firewall rules, so deleting the entry from the list does not close the port. Remove the entry, then delete the rule yourself:

```bash
sudo ufw status numbered
sudo ufw delete <number>
```

Delete the IPv4 and IPv6 lines separately, highest number first. Then run the monitoring playbook so the watcher stops expecting the listener.
