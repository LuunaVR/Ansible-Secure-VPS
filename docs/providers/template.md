# Provider Name

Copy this file, rename it after your provider and fill in every line. Write "untested" or "unknown" where you do not know; do not guess. Keep private values (account names, server identifiers, addresses, panel URLs) out of any copy that is published.

- **Last reviewed:**
- **Plan or product type:**
- **Virtualisation (for example QEMU/KVM):**
- **Image used (operating system and version):**

## Console access

- How to open it:
- Works with the server firewall closed:
- Works when SSH is broken:
- Works when the network configuration is broken:
- Login needed at the console (which account, which password):
- Limits (keyboard layout, paste, time-out):

## Firewall layer

- Provider firewall available:
- Default policy (allow-list with default deny):
- Stateful:
- Covers IPv6:
- A rule for IPv4 also opens IPv6:
- UDP handling:
- ICMP and ICMPv6 handling:
- Changes apply immediately:
- How this was tested:

## Snapshots

- Filesystem-consistent (guest agent freeze) or crash-consistent:
- Includes memory and running processes:
- Restore reboots the server, typical duration:
- Number of snapshots allowed and cost:
- Stored on the same infrastructure as the server:
- Deleted on reinstall or server deletion:
- Backups offered separately:

## Guest agent

- Present and running:
- Used for (shutdown, freeze, key push, instance data):
- Commands allowed:
- Periodic freeze (interval and duration):
- Writes keys into a home directory (and how):
- Decision (keep, restrict) and reason:

## Traffic accounting

- What counts towards the limit:
- Limit and what happens above it:
- Where to see usage:

## Rescue mode

- How to enter and leave:
- Operating system it boots:
- Disk attached and writable:
- Side effects (address, credentials):

## Network and DNS

- Outbound TCP 853 works (needed for strict encrypted DNS):
- Plaintext resolvers set by the provider (and how they are removed):
- IPv6 available and router advertisement handling:

## Image defaults to override

- Root or password login enabled by default:
- cloud-init present and what it configures:
- Provider packages or services shipped:

## Panel account security

- Two-factor authentication available and enabled:
- Account recovery method:
- Other people with access:

## Open questions

-
