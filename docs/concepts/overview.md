# Overview

`luunavr.secure_vps` is an Ansible collection that turns a fresh Linux VPS into a hardened, monitored and verifiable host. It is a baseline: it knows nothing about what you will run on the server. A website, a service or a database all sit on top of it and only tell the firewall which ports they need (see [Services and Ports](services-and-ports.md)).

<div class="diagram">
<a class="diagram-light" href="../assets/diagrams/overview-light.png"><img src="../assets/diagrams/overview-light.png" alt="Your admin laptop sends encrypted traffic through the provider firewall and the server firewall into a WireGuard tunnel on your server, which leads to SSH access. The Secure VPS Baseline hardens SSH, configures the server firewall and installs the monitoring tools, which send alerts to your Discord channels. Your workload declares its ports to the server firewall. You can also log in to the provider console, which gives recovery access to the server."></a>
<a class="diagram-dark" href="../assets/diagrams/overview-dark.png" aria-hidden="true" tabindex="-1"><img src="../assets/diagrams/overview-dark.png" alt=""></a>
</div>

## What it does

The collection is made of small roles. Each one does one job and can be applied on its own.

| Layer | Roles | Result |
|---|---|---|
| Checks | `preflight`, `base_packages` | Inputs and host checked before any change; fail2ban, chrony and unattended-upgrades installed |
| Access | `access_cutover`, `accounts`, `ssh_hardening`, `su_restriction`, `wireguard_bootstrap` | Key-only SSH, a staged cutover with automatic rollback, an administrator account (and an optional automation account), `su` limited to one group, a private WireGuard administration network |
| Network | `ufw_baseline`, `fail2ban_ignore`, `dns_dot` | Default-deny firewall that owns its rules, SSH reachable only through the tunnel (rate limited without one), encrypted and validated DNS, no ban of the administrator network |
| Host | `sysctl_hardening`, `auditd`, `sysstat_tuning` | A few extra kernel settings, focused local audit logging, one system activity sample per minute |
| Monitoring | `monitoring_agent`, `monitoring_netdata` | Optional Discord notifications, security watcher, daily digest, external heartbeat, health check, optional local-only dashboard |
| Verification | `verify_baseline` | About 60 read-only checks that report PASS, FAIL or SKIP |

Three playbooks tie the roles together:

- `luunavr.secure_vps.baseline` checks the inputs, then applies access, network and host hardening. Order matters: inputs first, the cutover tool before the SSH hardening, accounts (groups and keys) before it, firewall last.
- `luunavr.secure_vps.monitoring` installs the monitoring agent and, optionally, Netdata.
- `luunavr.secure_vps.verify` runs the read-only checks and fails when one check fails.

Every variable is described in the generated [variables reference](../reference/variables.md); the roles are listed in the [roles reference](../reference/roles.md).

## Design principles

- **Administration through a tunnel only.** The single public service is the WireGuard UDP port (or, without a tunnel, rate-limited key-only SSH). See [Access Model](access-model.md).
- **Layers that assume the previous one failed.** See [Security Layers](security-layers.md).
- **Idempotent and ownership-aware.** Roles converge to the same state on every run and never remove things they do not own. The firewall role removes only rules it added itself (marked `secure-vps:`) and only when they are no longer wanted; rules it does not know about are kept and, when they allow access from anywhere, reported.
- **Verified, not assumed.** The verification playbook checks the effective configuration of the host (for example the values sshd actually uses), not only the files.
- **Quiet, trustworthy alerts.** One message per event, severity shown by colour, cooldowns and recovery messages. See [Monitoring](monitoring.md).
- **No secrets in the repository.** See [Secrets and Privacy](secrets-and-privacy.md).

## What it deliberately does not do

- It does not install or configure your workload.
- It does not manage your provider's panel, firewall or snapshots. You do that yourself, and [Providers](../providers/README.md) lists what to document.
- It does not back up data. Snapshots are restore points, not backups.
- It does not encrypt the disk. The provider and hypervisor can read the disk and memory of the guest anyway.
- It does not do network intrusion detection, file integrity monitoring or central log collection. Auditd is local only.
- It does not protect against a compromised provider account, which is equivalent to root on the server (see the [Threat Model](threat-model.md)).
- It does not rotate credentials or time-limit automation access. Permanent automation access is a documented, accepted risk with a kill switch.
- It does not monitor your public services from outside. The heartbeat only tells you when the whole host goes silent.

## Support matrix

| Item | Status |
|---|---|
| Operating system | Ubuntu 26.04 is tested. Other distributions are not tested. |
| Ansible | ansible-core 2.20.1 was used on the test server and 2.20.12 runs in CI; use 2.20.7 or newer (see the prerequisites). |
| Local mode | Tested: run `ansible-playbook -i 'localhost,' -c local ...` on the server itself. This is the mode in use because Windows cannot be an Ansible controller. |
| Remote-controller mode | Supported by the layout of the collection (inventory, privilege escalation) but untested. |
| Virtualisation | Any VPS. The optional freeze monitor needs a QEMU/KVM guest agent. |
| Firewall | UFW. |
| Encrypted DNS | Only where `systemd-resolved` is active. |

## Where to go next

- [Access Model](access-model.md) explains how you reach the server and what to do when you cannot.
- [Threat Model](threat-model.md) states what is protected, against whom, and what is accepted.
- [Decision records](../decisions/README.md) explain why each choice was made and how to reverse it.
