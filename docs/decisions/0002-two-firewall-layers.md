# 0002 Two Firewall Layers

## Decision

Use the provider's firewall as a coarse outer allow-list and UFW inside the server as the detailed layer. UFW is kept in preference to writing raw nftables rules.

## Context

A single firewall is a single point of failure. A rule mistake, a service that adds its own rules, or a compromised server can each open a port that was meant to stay closed.

## Reasoning

- The provider firewall cannot be changed from inside the VM, so a compromised server cannot open it. It also stays in force when software on the server, such as a container engine, bypasses UFW.
- UFW is under configuration management and can express interface-specific rules, such as SSH only on the tunnel interface.
- A mistake in one layer is caught by the other. An unwanted connection can pass the provider rule and still be dropped by UFW.
- UFW's rule language is simple enough to review at a glance and is available on the supported distribution. Raw nftables offers more power than this baseline needs.
- The `ufw_baseline` role marks every rule it adds with a `secure-vps:` comment and adds each only when its exact command is absent, so repeated runs change nothing. It removes only marked rules, and only when they are no longer wanted (see [decision 0014](0014-firewall-rule-ownership.md)); unknown rules are never removed.
- When first enabling a firewall on a remote server, keep an existing session open and test a fresh connection before closing it. The collection does this for you: it keeps a temporary public SSH rule until you confirm the tunnel from a new session (see [decision 0013](0013-staged-access-cutover.md)).
- Docker (and other software that publishes ports itself) adds firewall rules that bypass UFW. A port published by a container is reachable even where UFW says it is closed, so this layer cannot protect it; that is one more reason for the provider firewall. See [Add a service](../how-to/add-a-service.md#docker-and-ufw).

Test your provider's firewall once: whether it is stateful, whether it covers IPv6, and whether an IPv4 rule also opens IPv6 (see [Providers](../providers/README.md)).

## How to reverse

Run `ufw disable` and `ufw reset` on the server to remove the inner layer, and delete the rules in the provider's panel to remove the outer layer. Do both only from the console or an existing session.
