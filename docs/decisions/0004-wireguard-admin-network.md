# 0004 WireGuard Administration Network

## Decision

Plain WireGuard, with no third-party service, is the only way to reach administration services. One private network (the examples use `10.0.0.0/24`) holds the server (`10.0.0.1`) and each administration device (for example `10.0.0.2`). The WireGuard UDP port is the only public service of the baseline. SSH is allowed in the firewall only on the tunnel interface, and the provider firewall has no SSH rule.

## Context

An administrator's home address is usually dynamic, so an IP allow-list does not work. Exposing SSH to the internet invites constant scanning. Dashboards such as Netdata should never be public.

## Reasoning

- A WireGuard port without a valid key does not answer, so the server looks silent to scanners. SSH authentication still applies on top.
- Each peer has one `/32` address. The generated server configuration has no forwarding and no NAT, so the server is not a router. On the clients, route only the server's tunnel address (a split tunnel) so normal traffic never uses it. A preshared key per peer is supported.
- sshd may listen on all interfaces, because the firewall limits who reaches it. SSH keys can additionally carry a `from=` restriction for the administrator's tunnel address.
- `AllowTcpForwarding local` keeps `ssh -L` available for troubleshooting; remote and agent forwarding are off.
- fail2ban ignores the tunnel network, so a mistake from your device cannot ban you.
- An on-demand client works well: it only needs to send traffic when you administer the server, and a new packet re-opens the mapping and re-handshakes.
- `wireguard_bootstrap` creates the configuration only when it is missing and never rewrites an existing one, so keys cannot change by accident. The server key is generated on the host and never appears on a command line. Client keys are generated on the devices.
- Credentials do not expire. Rotate them on suspicion or when a device is lost.
- If you later run a container engine, keep its address pools away from the tunnel range, publish administration ports only to the tunnel address or loopback, and remember that containers can bypass UFW.

## How to reverse

Open SSH on the public interface in UFW and in the provider firewall, and remove the tunnel-only rule. Do this from the provider console. Stop and disable `wg-quick@wg0` and delete `/etc/wireguard/wg0.conf` to remove the tunnel. Reversing weakens the access model considerably; prefer adding a second path (for example a bastion) instead.
