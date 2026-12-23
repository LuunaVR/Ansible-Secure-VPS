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
| `id` | Short unique name: lowercase letters, digits, hyphen and underscore, starting with a letter or digit. It appears in the firewall rule comment. You can rename it later: the rule stays and only its comment changes. |
| `protocol` | `tcp` (default) or `udp`. |
| `port` | 1 to 65535. |
| `exposure` | `public` (open to everyone), `tunnel-only` (the default; reachable only through the tunnel) or `local` (loopback only, no rule needed). |

An invalid entry, or two entries with the same port, protocol and exposure, stops the run before anything is changed. Port `22/tcp` is not allowed here, because the baseline manages SSH itself.

## 2. Apply

The firewall comes from the baseline, and the list of expected listeners comes from the monitoring role, so run both, in this order:

```bash
sudo -i
```

In the root shell:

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
| `public` | `ufw allow 443/tcp comment 'secure-vps: web'` |
| `tunnel-only` | `ufw allow in on wg0 to any port 80 proto tcp comment 'secure-vps: dashboard via tunnel'` |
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

### Programs that open their own UDP ports

Some programs open UDP sockets on ports they pick themselves, for their own outgoing traffic. A game server built on the Steam library does this at every start, on new random ports each time. Nothing has to reach those ports, so they stay closed in the firewall, but the watcher and the verification would report each one as an unexpected public listener.

Declare the program and the account it runs as:

```yaml
secure_vps_expected_udp_programs:
  - {program: gameserver.x86_64, user: game}
```

A UDP socket is then expected on any port when every process that holds it is that program and the socket belongs to that account. The same name under another account, a socket owned by root, a TCP socket and a socket shared with another program are still reported. `ss` shows process names cut to 15 characters, so only the first 15 are compared. The program's fixed ports still go in `secure_vps_services`, which is what opens the firewall for them. Run the monitoring playbook after a change, as for services.

## 4. Verify

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.verify -e @host_vars.yml
```

The verification knows your declared services, because it reads the same `secure_vps_services` list (pass the same variables file). A `public` service is expected: its firewall rule and its listener are not reported, and it may also be stopped without failing the check. A `tunnel-only` service must stay on the tunnel interface, and a rule on the tunnel for a port nothing declares is reported as stale. Anything else that allows access from anywhere is reported as unexpected public exposure, which is the point of the check.

Do not turn the failure off to get a green result: `-e verify_baseline_fail_on_failure=false` only collects a report, and a valid configuration does not need it. If a check fails for a service you declared, the declaration (port, protocol or exposure) does not match what the host really does; fix that.

Then test from outside: a public port answers, and a tunnel-only port times out from the public side and answers through the tunnel.

## Remove a service

Remove the entry from `secure_vps_services` and run the baseline again. The firewall role removes the rule it added for that service (its comment starts with `secure-vps:`), IPv4 and IPv6 together. It never removes a rule it did not add: if you opened the port yourself, delete that rule with `sudo ufw status numbered` and `sudo ufw delete <number>`, highest number first. Then run the monitoring playbook so the watcher stops expecting the listener.

## Docker and UFW

!!! warning "Published container ports bypass UFW"
    Docker (and other container engines) insert their own firewall rules ahead of UFW's. A port you publish with `-p 8080:80` is reachable from the internet even if UFW says it is closed, and `exposure: tunnel-only` in `secure_vps_services` does **not** protect it. The same is true of any software that manages the firewall itself.

If you run containers:

- Publish only to an address you control, for example `-p 10.0.0.1:8080:80` (the tunnel address) or `-p 127.0.0.1:8080:80` (this host only), never to all addresses, for a service that must not be public.
- Treat the provider's firewall as the real boundary for container ports, and keep it closed by default.
- The verification reports a public listener that is not declared and the watcher raises a critical alert for it, so an accidentally published port is noticed; declare a port that is public on purpose.
- Container engines usually turn on IP forwarding, which the verification expects to be off (`IP forwarding off`). That check is about the tunnel server role; on a host that runs containers, expect it to fail and note it as an accepted difference.
