# 0014 Firewall Rules Are Owned by Their Comment

## Decision

Every firewall rule the collection adds carries a comment that starts with `secure-vps:`. The collection removes only rules with that comment, and only when they are no longer wanted. Every other rule is kept, and those that allow access from anywhere are reported.

- A changed WireGuard port, a service removed from `secure_vps_services`, the closed temporary SSH rule or a switch between tunnel and public SSH leaves an obsolete managed rule, which the next run removes. New rules are added before obsolete ones are removed, and the firewall is enabled last. A renamed service keeps its rule; only the comment changes.
- Rules without the comment (your own, your provider image's, another tool's) are never deleted. The run prints how many of them allow access from anywhere, and the verification reports them as unexpected exposure. A `limit` rule counts like an `allow` rule: it lets everyone in too, only more slowly.
- Without the tunnel, SSH gets a rate-limited rule (`ufw limit`), and services cannot be tunnel-only.
- UFW's IPv6 handling is switched on, because UFW leaves IPv6 unfiltered otherwise.

## Context

The first version only ever added rules, which was safe but left stale rules open: change the WireGuard port or remove a service and the old port stayed open until someone noticed. Deleting rules blindly would be worse, because a firewall rule you wrote yourself is your decision, not the baseline's.

## Reasoning

- Ownership has to be recorded where the firewall itself keeps it. A comment travels with the rule, survives reboots and `ufw reset` mistakes in the right direction, and needs no extra state file.
- Deleting by the exact rule specification, only for rules whose comment shows they are ours, cannot touch a rule that merely looks similar.
- Reporting what we do not own, instead of deleting it, keeps the owner in control and still makes unexpected exposure visible.

## Limits

- A rule you added yourself that is identical to one the baseline wants (same action, port, protocol and interface) takes the ownership comment the next time the baseline runs, because UFW updates the comment of an identical rule (checked on UFW 0.36.2, Debian and Ubuntu 26.04). It is managed from then on: if the baseline later stops wanting it, for example because you remove the service, the baseline deletes it. Rules that differ in any way are never touched.
- Software that manages the firewall itself, such as a container engine, bypasses UFW (see [Add a service](../how-to/add-a-service.md#docker-and-ufw)).

## How to reverse

Delete the managed rules by hand with `ufw status numbered` and `ufw delete`, or remove the `ufw_baseline` role. The comment prefix is an interface: do not change it without a migration.
