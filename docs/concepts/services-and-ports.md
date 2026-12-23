# Services and Ports

The baseline does not know what your server runs. A workload tells the baseline what it needs through one variable, `secure_vps_services`. The firewall rules and the list of expected listeners are both derived from it, so the firewall, the watcher and the documentation of what is open cannot drift apart.

## The contract

`secure_vps_services` is a list. Each entry has four fields:

| Field | Required | Default | Meaning |
|---|---|---|---|
| `id` | yes | none | Short unique identifier: lowercase letters, digits, hyphen and underscore, starting with a letter or digit. Used in the firewall rule comment. |
| `protocol` | no | `tcp` | `tcp` or `udp` |
| `port` | yes | none | Port number, 1 to 65535 |
| `exposure` | no | `tunnel-only` | `public`, `tunnel-only` or `local` |

Example:

```yaml
secure_vps_services:
  - {id: web, protocol: tcp, port: 443, exposure: public}
  - {id: web-query, protocol: udp, port: 27015, exposure: public}
  - {id: admin-panel, protocol: tcp, port: 8080, exposure: tunnel-only}
  - {id: database, protocol: tcp, port: 5432, exposure: local}
```

The default is `tunnel-only`: forgetting to say who may connect leaves the port closed to the internet.

## Exposure

| Exposure | Firewall rule | Expected listener |
|---|---|---|
| `public` | `ufw allow <port>/<protocol>` with the comment `secure-vps: <id>`, open to everyone | Expected on a non-tunnel, non-loopback address |
| `tunnel-only` | `ufw allow in on <tunnel interface> to any port <port> proto <protocol>`, comment `secure-vps: <id> via tunnel` | Expected on the tunnel network |
| `local` | None | Not expected on any network address (loopback is ignored) |

The service itself must bind to the right address. A tunnel-only service should listen on the tunnel address or loopback, not on every address.

## How the firewall rules are derived

Every entry is checked before the run changes anything (identifier pattern, protocol, port range, exposure, and no two entries with the same port, protocol and exposure). The `ufw_baseline` role then builds one list of rules: the baseline rules, followed by one rule per `public` or `tunnel-only` service. Each rule is added only when its exact command is not already present in `ufw show added`, so repeated runs change nothing.

!!! note "Which rules does the role own?"
    Every rule the role adds carries a comment that starts with `secure-vps:`. The role removes only such rules, and only when they are no longer wanted: a changed WireGuard port, a service you removed from the list, or the temporary SSH rule of the access cutover. Renaming a service `id` is safe: the rule stays and only its comment changes. It never removes a rule without that comment, for example one you added yourself, and it tells you how many such rules allow access from anywhere, with `allow` or with `limit`. Rules from a pre-release build of the collection have no such comment. One that is identical to a rule the baseline wants takes the comment on the next run; any other is not managed, so delete it by hand once with `ufw delete`.

The provider firewall is separate and is not managed by the collection. Keep it in step by hand: open a port in UFW first and then in the provider's panel, and close it in the panel first and then in UFW.

## How expected listeners are derived

The security watcher in `monitoring_agent` compares the sockets that are really listening with an approved list built from the same variables:

- **Public listeners expected:** SSH (`tcp:22`, because sshd binds every address and the firewall limits it to the tunnel), the WireGuard UDP port, and every `public` service.
- **Tunnel listeners expected:** SSH, the Netdata port when Netdata is enabled, and every `tunnel-only` service.

A listener outside these lists is reported: critical when it is reachable from outside the tunnel, a warning when it is on the tunnel network. A service that you declared `local` but that actually binds every address therefore raises an alert, which is exactly what you want to know.

## Baseline services versus workload services

| Kind | Where it comes from | Examples |
|---|---|---|
| Baseline services | The roles themselves, from their own variables (`secure_vps_wireguard_port`, `secure_vps_netdata_enabled`, SSH) | WireGuard UDP port (public), SSH (tunnel only), Netdata (tunnel only) |
| Workload services | `secure_vps_services`, owned by whatever you deploy | A web server, an application server, a database |

Never list the baseline services in `secure_vps_services`; they already have their rules and expected listeners.

## Generating the list from a registry

For anything more than a couple of services, keep one registry of everything the host runs, for example a YAML file in the workload's repository with one entry per service, and generate `secure_vps_services` from it instead of maintaining the firewall by hand. A small script or a lookup in your workload's playbook can read the registry, keep the entries that apply to this host, and pass them to the baseline as a variable. The registry then drives:

- the firewall rules, through this contract;
- the expected listeners of the security watcher;
- your own documentation of what is open.

Two practical notes:

- Extra variables (`-e`) override play variables and host variables. If you generate the list and pass it with `-e`, it replaces any `secure_vps_services` defined elsewhere rather than merging with it.
- Container engines add their own firewall rules and can bypass UFW. Publish administration ports to the tunnel address or loopback only, keep the engine's address pools away from the tunnel range, and rely on the provider firewall as the outer layer.

See the generated [variables reference](../reference/variables.md) for the exact definitions.
