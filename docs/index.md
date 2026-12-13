# Ansible-Secure-VPS

`luunavr.secure_vps` is an Ansible collection that turns a fresh Linux VPS into a hardened, monitored and verifiable host. It is a reusable baseline: it knows nothing about what you will run on the server, and it leaves room for any workload on top.

## What you get

- **Private administration.** SSH accepts keys only, from one login group, and the firewall lets it in on a private WireGuard tunnel only (or, if you choose no tunnel, key-only SSH rate limited by the firewall and fail2ban). A staged cutover keeps your current way in open until you have proven the new one, and rolls the SSH configuration back by itself if you never confirm.
- **A default-deny firewall (UFW)** that owns the rules it adds, removes only those, and only when they are no longer wanted. Rules you added yourself are kept and, if they open something to the world, reported.
- **Hardened accounts.** An administrator account (sudo with a password), root-owned key files, `su` limited to one group. An automation account (`agent`) with an emergency kill switch is available, but off unless you turn it on.
- **Kernel, DNS and audit hardening.** A few low-risk kernel settings, optional strict DNS-over-TLS with DNSSEC (checked with a real lookup and rolled back if names stop resolving), focused local audit logging, and fail2ban that never bans your tunnel.
- **Monitoring.** A small notification agent that reports to Discord channels (security events, boot and reboot notices, a daily digest), pings an external dead-man's-switch check, and watches its own health. Discord and the heartbeat are optional and can be added later. Optional local-only Netdata.
- **Verification.** A read-only check of about 60 points that tells you whether the host still matches the baseline, following the features you selected.

## Who it is for

You run a Linux VPS (a web service, a game server, a bot, a build box) and want a secure starting point that you can rebuild from code. You are comfortable on the command line and have console access to the server through your provider. It is not a turnkey application stack and it does not manage backups of your data.

## How it works

Three playbooks ship in the collection:

| Playbook | Purpose |
|---|---|
| `luunavr.secure_vps.baseline` | Input checks, packages, the staged access cutover, accounts, SSH, `su`, kernel settings, optional encrypted DNS, auditing, fail2ban, the WireGuard tunnel, sysstat and the firewall. |
| `luunavr.secure_vps.monitoring` | The notification agent and, optionally, local-only Netdata. |
| `luunavr.secure_vps.verify` | The read-only verification. |

You pin the collection to a git commit, describe your host in a variables file, and run the playbooks on the server itself (local mode). Every variable is documented in the [variables reference](reference/variables.md).

## Where to start

1. [Prerequisites](getting-started/prerequisites.md)
2. [Install the collection](getting-started/install-the-collection.md)
3. [Configure your host](getting-started/configure.md)
4. [First run](getting-started/first-run.md)
5. [Verify and reboot](getting-started/verify-and-reboot.md)
6. [Next steps](getting-started/next-steps.md)

!!! warning "Keep console access open"
    Keep console access to the server open while you follow the first run. It is your way back in if a step goes wrong.

## Status and support

| Item | Status |
|---|---|
| Collection version | 0.1.0 |
| Licence | [AGPL-3.0-only](https://github.com/LuunaVR/Ansible-Secure-VPS/blob/main/LICENSE) |
| Tested operating system | Ubuntu 26.04 |
| Tested ansible-core | 2.20.1 on a server, 2.20.12 in CI (2.20.7 or newer is recommended, 2.20.0 is the minimum) |
| Local mode (run on the server itself) | Tested (the core roles); the staged access cutover and the newer roles are tested against simulated commands only, see [Testing](development/testing.md) |
| Remote-controller mode (run from Linux or macOS over SSH) | Supported by the layout, untested |
| Windows as an Ansible controller | Not possible (Ansible does not run natively on Windows) |
| Other distributions | Untested; the roles use apt and systemd |
| Hosting providers | Provider independent; provider steps such as snapshots, rescue mode and panel firewalls are done by hand |

Report problems on the [issue tracker](https://github.com/LuunaVR/Ansible-Secure-VPS/issues).

## Documentation map

### Getting started

- [Prerequisites](getting-started/prerequisites.md): what the server, the controller and your device need.
- [Install the collection](getting-started/install-the-collection.md): pin a version and install it.
- [Configure](getting-started/configure.md): host variables, keys, tunnel peers and secret files.
- [First run](getting-started/first-run.md): the safe order, preview, apply and prove idempotence.
- [Verify and reboot](getting-started/verify-and-reboot.md): run the checks, reboot, check again.
- [Next steps](getting-started/next-steps.md): add a workload, set up notifications, update the pin.

### How-to guides

- [Connect through the tunnel](how-to/connect-through-the-tunnel.md)
- [Recover from a lockout](how-to/recover-from-a-lockout.md)
- [Add or replace a WireGuard device](how-to/add-or-replace-a-wireguard-device.md)
- [Use the agent kill switch](how-to/use-the-agent-kill-switch.md)
- [Operate notifications](how-to/operate-notifications.md)
- [Recover DNS](how-to/recover-dns.md)
- [Add a service](how-to/add-a-service.md)
- [Keep the baseline up to date](how-to/keep-the-baseline-up-to-date.md)
- [Rebuild or migrate to another host](how-to/rebuild-or-migrate-to-another-host.md)

### Reference

- [Variables](reference/variables.md) (generated)
- [Roles](reference/roles.md) (generated)
- [Verification checks](reference/verification-checks.md)
- [Notifications](reference/notifications.md)
- [Commands and files on the host](reference/commands-and-files.md)

### Concepts and decisions

- [Overview](concepts/overview.md)
- [Security layers](concepts/security-layers.md)
- [Access model](concepts/access-model.md)
- [Services and ports](concepts/services-and-ports.md)
- [Monitoring](concepts/monitoring.md)
- [Secrets and privacy](concepts/secrets-and-privacy.md)
- [Threat model](concepts/threat-model.md)
- [Decisions](decisions/README.md)
- [Hosting providers](providers/README.md)
