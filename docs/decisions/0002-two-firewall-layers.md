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
- The `ufw_baseline` role only adds rules, each only when its exact command is absent, so repeated runs change nothing and unknown rules are never removed.
- When first enabling a firewall on a remote server, keep an existing session open and test a fresh connection before closing it. Some administrators also schedule an automatic disable beforehand and cancel it after the test.

Test your provider's firewall once: whether it is stateful, whether it covers IPv6, and whether an IPv4 rule also opens IPv6 (see [Providers](../providers/README.md)).

## How to reverse

Run `ufw disable` and `ufw reset` on the server to remove the inner layer, and delete the rules in the provider's panel to remove the outer layer. Do both only from the console or an existing session.
