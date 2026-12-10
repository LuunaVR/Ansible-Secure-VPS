# Providers

The baseline is provider-neutral, but a hosting provider decides several things the baseline cannot see or change: how you get in when everything else fails, what the outer firewall does, what a snapshot really contains, and what runs inside your server on the provider's behalf. Document these facts once per provider, in your own configuration repository, before you rely on them.

Do not put anything private in such a document if it is public: no account names, server identifiers, addresses or panel URLs of your own.

## What is provider-specific

| Area | Why it matters |
|---|---|
| Console access | The way back in after a lockout. It works without the network, SSH or any firewall. |
| Firewall layer | An outer layer outside the VM that a compromised server cannot change. |
| Snapshots | Restore points; their exact behaviour decides what you can safely restore. |
| Guest agent | Software the provider runs inside your VM, with its own privileges and side effects. |
| Traffic accounting | Limits, billing and what counts towards them. |
| Rescue mode | Recovery when the console and the installed system are unusable. |
| Panel account security | Panel access is equivalent to root on the server. |

## Checklist of provider facts worth documenting

Use [template.md](template.md) as a form. For each item, note how you found out (documentation, support answer, your own test) and mark anything untested as untested.

### Console access

- How to open it, and whether it needs a password for the account you log in with (so you know whether an emergency login must exist).
- Whether it still works when the server's firewall is closed, when SSH is broken and when the network configuration is broken.
- Keyboard layout, paste support and session time limits, which matter when typing a long command or a key.

### Firewall layer

- Whether a provider firewall exists, and whether you can attach it to the server by default.
- Whether it is an allow-list with a default deny, and whether it is stateful (replies to outgoing connections come back without a rule).
- Whether it covers IPv6, and whether a rule for IPv4 also opens IPv6. Test this once from a real IPv6 client with a temporary port, and remove the test rules afterwards.
- How UDP and ICMP are handled, since the WireGuard port is UDP and path MTU discovery needs ICMP.
- Whether changes apply immediately, and whether the firewall can be bypassed by anything inside the VM.

### Snapshots

- Whether a snapshot is taken live and filesystem-consistent (a guest agent freezes the filesystem) or crash-consistent.
- **Whether memory and running process state are included.** If not, a restore is a cold boot of an old disk, and running state is lost.
- Whether restoring reboots the server and how long it takes, so you can plan downtime.
- How many snapshots you may keep, whether they cost anything, whether they live on the same infrastructure as the server, and whether they are deleted when the server is reinstalled or deleted.
- Remember that snapshots are restore points, not backups.

### Guest agent

- Whether a guest agent runs inside the VM, and what the provider uses it for: graceful shutdown, filesystem freeze for snapshots, pushing keys or passwords, reading instance data.
- Which commands it accepts. Many agents allow everything by default.
- Whether it freezes the filesystem periodically, how often, and for how long. If it does, short write stalls follow; the optional freeze monitor measures them (see [decision 0012](../decisions/0012-freeze-monitoring.md)).
- Whether features such as key push write into a home directory, and in what format. The baseline keeps keys in root-owned files, so such pushes have no effect on SSH.
- Whether restricting the agent would break provider features. Whoever controls the panel already has the console, rescue mode and snapshot restore, so restricting the agent usually gains little.

### Traffic accounting

- What counts: inbound, outbound or both, and whether tunnel traffic is treated like any other.
- Monthly limits, throttling or overage charges, and how to see current usage.
- Whether your monitoring heartbeat and notification traffic matter (they are tiny).

### Rescue mode

- How to enter and leave it, and which operating system it boots.
- Whether your disk is attached, writable and mountable from it.
- Whether it changes the server's address or credentials.

### Other facts worth noting

- Default services and packages the image ships (provider tooling, a default root or password login, cloud-init) and how the baseline overrides them.
- Panel account protection: two-factor authentication, recovery options, who else has access.
- DDoS filtering the provider offers, if any.
- Whether outbound TCP 853 works, which strict encrypted DNS needs. Check before you enable `dns_dot`.
- Whether the provider's network protects IPv6 router advertisements.
