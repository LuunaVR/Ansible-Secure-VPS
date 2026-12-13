# Access Model

Administration happens only through a private WireGuard tunnel. The one public service of the baseline is the WireGuard UDP port. Everything else, including SSH and the optional Netdata dashboard, is invisible from the internet.

<div class="diagram">
<a class="diagram-light" href="../assets/diagrams/access-and-network-light.png"><img src="../assets/diagrams/access-and-network-light.png" alt="Your admin laptop sends encrypted UDP traffic through the provider firewall and the server firewall to the WireGuard tunnel on your server. Through the tunnel it reaches key-only SSH and the Netdata dashboard. Other internet users can reach only declared public ports. You can also log in to the provider console, which gives recovery access to the server."></a>
<a class="diagram-dark" href="../assets/diagrams/access-and-network-dark.png" aria-hidden="true" tabindex="-1"><img src="../assets/diagrams/access-and-network-dark.png" alt=""></a>
</div>

## The tunnel

- The tunnel network is a private range. Examples in this documentation use `10.0.0.0/24`, with the server at `10.0.0.1` and the admin laptop at `10.0.0.2`.
- The role `wireguard_bootstrap` creates the tunnel configuration only when it is missing. It generates the server key on the host, never on a command line, and never rewrites an existing configuration, so keys cannot change by accident. Client keys are generated on each device; only public keys are given to the role, plus an optional preshared key file per peer.
- The generated server configuration has one `[Peer]` per device with a single `/32` address, no forwarding rules and no NAT. Configure each client to route only the server's tunnel address, so normal traffic never goes through the server.
- Because the tunnel does not depend on a fixed home address, no IP allow-list is needed. A WireGuard port without a valid key does not answer.

## Firewall

`ufw_baseline` sets the default policy to deny incoming and allow outgoing, then adds:

- the WireGuard UDP port, open to everyone;
- SSH (22/tcp) only on the tunnel interface (`wg0`);
- the Netdata port (19999/tcp) only on the tunnel interface, when Netdata is enabled;
- rules for services you declare (see [Services and Ports](services-and-ports.md)).

The provider's panel firewall should allow only the same public ports (the WireGuard port and any public workload port), and no SSH rule. The two layers are explained in [decision 0002](../decisions/0002-two-firewall-layers.md).

`fail2ban_ignore` adds the tunnel network and loopback to fail2ban's ignore list, so a mistake from your own device cannot ban you.

## SSH

`ssh_hardening` installs a drop-in named `00-hardening.conf`. The `00-` prefix matters: sshd keeps the first value it reads for a keyword, so this file wins over provider and cloud-init files. The effective settings are:

| Setting | Value |
|---|---|
| Root login | off |
| Password and keyboard-interactive login | off |
| Authentication methods | `publickey` only |
| Key files | root-owned, `/etc/ssh/authorized_keys/%u` |
| Who may log in | members of one group (default `ssh-users`) |
| Attempts and grace time | 3 attempts, 30 seconds |
| Forwarding | local forwarding (`ssh -L`) allowed for troubleshooting; remote, agent and X11 forwarding off |

The file is validated with `sshd -t` before the service is reloaded. On hosts that use cloud-init, a second file stops it from re-enabling SSH password login.

## Accounts

| Account | Login | sudo | su |
|---|---|---|---|
| Administrator (default `admin`) | key, optionally restricted to the tunnel address | with a password | allowed |
| Automation (default `agent`) | key, optionally restricted to the tunnel address | none by default; optional permanent passwordless sudo | not allowed |

- Keys live only in root-owned files. A compromised account cannot add its own key, and keys that a provider's panel might push into a home directory are ignored.
- Each key can be restricted to the administrator's tunnel address (`accounts_key_from`, written as `from="10.0.0.2"`). A stolen key is then useless from anywhere else.
- `su_restriction` requires membership of the su group (default `su-allowed`) to become root with `su`. Only the administrator is a member. Root itself and sudo are unaffected. The baseline does not manage the root password; keep a way to log in at the provider console (see Recovery below).

## Automation account and kill switch

Passwordless sudo for an automation account is optional (`accounts_agent_passwordless_sudo`). When you enable it you accept a permanent privileged login that anything controlling that key can use. The baseline makes this risk visible and reversible rather than pretending it away:

- the key is tied to the tunnel address;
- audit logging records every command, with the original login attached even through sudo;
- the security watcher reports logins and sudo use;
- the `agent-access` command revokes access at once.

`agent-access` is installed as `/usr/local/sbin/agent-access` and run with sudo from the administrator account:

| Command | Effect |
|---|---|
| `agent-access off` | Moves the key file and the sudo rule to a root-only stash, expires the account, terminates its sessions and processes, and logs the action |
| `agent-access on` | Restores the key file and the sudo rule (validated with `visudo`) and un-expires the account |
| `agent-access status` | Shows whether the key, the sudo rule, the account and any sessions or processes are present |

!!! warning "The kill switch is a lever, not a boundary against root"
    If the automation account was already used to gain persistent root access (a backdoor, a root-owned service, changed files), `off` does not undo that. Restore a snapshot or rebuild instead.

## Recovery

The tunnel is a single point of access, so plan for it failing:

1. **Tunnel is off on your device.** Turn it on. This is the most common cause.
2. **Tunnel is on but SSH fails.** Check the key restriction (`from=`), the group membership and the firewall rule for the tunnel interface.
3. **Cannot reach the server at all.** Log in to your provider's panel and open its console. Fix the firewall or SSH configuration from there. The console does not depend on any firewall or on SSH.
4. **Console unusable.** Use the provider's rescue mode to mount the disk, or restore a snapshot.
5. **Panel login lost.** Use the provider's account recovery. The panel account is as powerful as root; protect it accordingly.

When changing the firewall or SSH on a remote server for the first time, keep an existing session open and test a second, fresh connection before closing the first one. Some administrators also schedule an automatic firewall disable beforehand and cancel it only after the new connection works; the roles do not do this for you.
