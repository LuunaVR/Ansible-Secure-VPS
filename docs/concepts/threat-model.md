# Threat Model

A short, honest statement of what the baseline protects, against whom, and what it does not.

## Assets

- The data and services your workload runs.
- The administration credentials: SSH keys, the administrator's sudo password, the emergency console login, the provider panel account, the WireGuard keys.
- The notification secrets (webhook URLs, heartbeat URL). Anyone holding them can send fake messages to your channels.
- The server's reputation: abuse from a compromised host can get it suspended.
- Your privacy: nothing the server publishes or sends should reveal who you are.

## Trust boundaries

- The **provider and its hypervisor** are trusted by necessity. They can read memory and disk and have console access, rescue mode and snapshots. No in-guest control beats that.
- Your **administration device** is trusted, and is the likeliest weak point. Whatever can run on it can use the keys it holds and the tunnel.
- The **internet** is untrusted.

## Attackers considered

| Attacker | Goal | Main controls |
|---|---|---|
| Automated internet scanners and brute-force bots | Guess a password, exploit an exposed service | No public SSH, key-only login, default-deny firewalls, fail2ban as a second layer |
| Someone with a stolen SSH key | Log in | Key restricted to the tunnel address, passphrase on the administrator key, tunnel needed first |
| A compromised unprivileged account on the server | Gain root or persist | Root-owned key files (cannot plant a key), `su` limited to a group, sudo with password, audit log |
| An operator mistake | Lock yourself out or expose a service | Two firewall layers, additive firewall role, console recovery, verification playbook |
| Someone watching the network | Read or tamper with DNS lookups | Strict DNS-over-TLS with DNSSEC |
| Silent failure | Go unnoticed | Security watcher, daily digest, external heartbeat |

## In scope

- Exposure of administration services to the internet.
- Weak authentication and account misuse on the host.
- Unnoticed changes to security-relevant configuration, and unexpected listeners.
- Lockout from your own changes.
- Loss of visibility when the host stops or goes silent.

## Out of scope

- A compromised provider account or hypervisor.
- Disk encryption on the server (the host can read it anyway).
- Network intrusion detection, file integrity monitoring, a central log store.
- Denial-of-service beyond whatever the provider filters.
- The security of your workload itself. A vulnerable application on a public port is still vulnerable.
- Backups and data loss.
- Physical access to your own devices.

## Accepted risks

These are stated plainly so you can decide whether they are acceptable for you. The baseline leaves each one as an explicit choice.

1. **Permanent automation access.** If you enable passwordless sudo for the automation account, anything controlling that key has root on the server at any time. There is no time limit and no routine rotation. The controls are the tunnel-bound key, the audit log, the security watcher, snapshots before larger changes and the kill switch. Revisit this when real user data or backups exist. Leave the option off if you do not need it.
2. **Malware on the administration device.** It can use the keys and the tunnel. Passphrases and a hardware key help; the baseline cannot prevent it.
3. **Provider panel equals root.** Protect the panel account with a strong password and two-factor authentication.
4. **No credential expiry.** SSH keys, passwords and WireGuard keys do not expire. Rotate them on suspicion or when a device is lost.
5. **Unlocked audit rules.** Audit rules can be changed without a reboot, which also means a root attacker can change them. The log itself is local, so a root attacker can also edit it.
6. **Plaintext DNS is refused.** If both resolver providers are unreachable, or outbound TCP 853 is blocked, name resolution fails. This is a deliberate trade for privacy and integrity.
7. **Repository key trust for Netdata.** The package signing key is pinned by fingerprint, but no independent published fingerprint was found to compare it with. The pin protects against a changed key, not against a compromise of the vendor itself.

## Residual risks

- A zero-day in WireGuard, OpenSSH or the kernel.
- Anything an attacker does before the security watcher or the heartbeat notices. Alerts are fast but not instant, and the heartbeat has a detection window of several minutes.
- A root attacker can stop the monitoring tools. The external heartbeat will notice the silence; the other signals will not.
- Notification channels are only as trustworthy as the account that owns them.
- Snapshots held at the same provider are lost with the provider account.
