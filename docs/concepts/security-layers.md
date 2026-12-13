# Security Layers

The baseline is a chain of independent protections. Each layer assumes the one before it has failed, so a single mistake or a single stolen secret does not give access to the server.

<div class="diagram">
<a class="diagram-light" href="../assets/diagrams/security-layers-light.png"><img src="../assets/diagrams/security-layers-light.png" alt="A chain of protections from the provider to your server: panel account, provider firewall, server firewall, WireGuard tunnel, key-only SSH, separate accounts, then monitoring and audit, with snapshots and backups at the provider as the recovery layer."></a>
<a class="diagram-dark" href="../assets/diagrams/security-layers-dark.png" aria-hidden="true" tabindex="-1"><img src="../assets/diagrams/security-layers-dark.png" alt=""></a>
</div>

## The chain, in order

| # | Layer | Where | What it stops | Provided by |
|---|---|---|---|---|
| 1 | Panel account | Provider | Someone taking over the server through the provider (panel access equals root) | You: strong password, two-factor authentication, a secure e-mail account |
| 2 | Provider firewall | Provider | Scans and attacks on ports that should be closed; mistakes in the server firewall | You: allow only the WireGuard port and any public workload port |
| 3 | Server firewall | Server | Everything the provider firewall misses; SSH from anywhere but the tunnel | `ufw_baseline` |
| 4 | WireGuard tunnel | Server | Anyone without a key: the port stays silent and administration is invisible from the internet | `wireguard_bootstrap` |
| 5 | Key-only SSH | Server | Password guessing, root login, planted keys, logins by accounts outside the login group | `ssh_hardening`, `accounts` |
| 6 | Separate accounts | Server | One credential doing everything: `su` needs a group, sudo needs a password for the administrator, the automation account can be switched off | `accounts`, `su_restriction` |
| 7 | Monitoring and audit | Server | Silent compromise and silent failure: unexpected logins, changed security files, stopped protections | `auditd`, `monitoring_agent`, `monitoring_netdata` |
| 8 | Recovery | Provider | Mistakes and damage: console access, rescue mode, snapshots, backups | You, see below |

Supporting measures that do not fit in one layer:

- `fail2ban_ignore` makes sure the ban list can never lock out the tunnel network.
- `sysctl_hardening` adds a few kernel settings the distribution and provider defaults do not cover.
- `dns_dot` keeps name resolution private and validated, with no silent plaintext fallback.
- `verify_baseline` checks that all of the above is really in effect.

## Why two firewalls

The provider firewall sits outside the virtual machine, so a compromised or misconfigured server cannot change it. It also stays in place when software on the server (a container engine, for example) adds its own rules and bypasses UFW. The firewall inside the server is detailed and under your configuration management. See [decision 0002](../decisions/0002-two-firewall-layers.md).

!!! note "Check what your provider's firewall does"
    Whether it is stateful, whether it covers IPv6, and whether a rule for one address family opens the other are provider facts worth testing once. See [Providers](../providers/README.md).

## The recovery layer

Prevention fails sometimes, so the last layer is the ability to recover:

- **Console access** of the provider works without the network, without SSH and without a firewall. It is the way back in after a lockout.
- **Rescue mode** attaches the disk to a rescue system when the console is not enough.
- **Snapshots** are restore points. Find out how your provider takes them (consistent or not, with or without memory) and how long a restore takes. They are not backups.
- **Backups** of the data you cannot lose belong elsewhere, independent of the server and of the provider account. The baseline does not provide them.

## What the layers do not cover

A layer only helps against what it can see. Malware on your administration device can use your keys and your tunnel; an attacker with panel access does not need any of the layers; a bug in WireGuard or in the kernel is outside what the baseline can prevent. These are discussed in the [Threat Model](threat-model.md).
