# 0010 Encrypted DNS with Strict Validation

## Decision

`systemd-resolved` uses strict DNS-over-TLS with certificate name validation and DNSSEC validation, against two independent non-filtering resolver providers over IPv4 and IPv6. `FallbackDNS` is empty and the routing domain is `~.`, so there is no silent plaintext fallback. It is optional (`secure_vps_dns_dot_enabled`) and applies only where `systemd-resolved` is active.

## Context

Provider-supplied resolvers see every lookup in plaintext and can tamper with answers. A DNS-over-TLS setup that falls back to plaintext when blocked gives no protection against an attacker who blocks the encrypted port.

## Reasoning

- Strict mode with no fallback means a block or a failure shows up as an error, not as silent downgrade.
- Programs read `/etc/resolv.conf`, not the configuration of `systemd-resolved`. If that file names another resolver, lookups skip the encrypted one, so the run stops before it changes anything and leaves the file to you.
- Two independent providers mean one outage does not stop name resolution.
- DNSSEC validation rejects forged answers for signed names.
- The configuration is a `resolved.conf.d` drop-in plus a drop-in beside the netplan-generated network unit that clears the provider's plaintext resolvers and search domain. Netplan and cloud-init files are untouched, so a regenerated configuration cannot silently undo it.
- Proof method: with only outbound TCP 853 blocked, lookups should fail instead of falling back (use a control with plaintext open to show the block was the cause); without the block they succeed and a name that fails DNSSEC validation is rejected. Both survive a reboot.
- The tunnel carries no DNS (split tunnel), so it does not interact.
- Trade-off: the provider cannot see or tamper with lookups, but an outage of both resolver providers, or a network that blocks TCP 853, breaks name resolution. Check outbound TCP 853 before enabling and keep console access.
- Recovery from the console: temporarily remove the two drop-ins, restart `systemd-resolved` and reload the network configuration.

## How to reverse

Set `secure_vps_dns_dot_enabled: false` (the role is then not applied), delete `/etc/systemd/resolved.conf.d/10-secure-vps-dot.conf` and the `10-secure-vps-dns-link.conf` drop-in, and restart `systemd-resolved` and reload the network configuration.
