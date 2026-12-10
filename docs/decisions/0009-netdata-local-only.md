# 0009 Netdata, Local Only

## Decision

Netdata, from the vendor's package repository, runs with no Cloud connection, no claiming and no anonymous statistics. It listens on loopback and the server's tunnel address only, accepts connections from the tunnel network only, and the firewall opens its port (19999/tcp) on the tunnel interface only. It is optional (`secure_vps_netdata_enabled`).

## Context

A dashboard is useful for resource history and alarms, but a public dashboard would leak system details and add attack surface.

## Reasoning

- Binding and firewalling both limit access to the tunnel, so a mistake in one still leaves the other. Nothing is published.
- The package is installed with service start blocked until the configuration exists, because an unconfigured Netdata listens on every address.
- A small set of collectors (system, disk space, control groups, per-application charts, and a few Go collectors for WireGuard, ping and systemd units), machine-learning anomaly detection off, and bounded retention (per-second data for 14 days, per-minute for 90 days, per-hour for a year). Measured on a 1 vCPU, 950 MB server at one-second sampling, it costs about 7 percentage points of one CPU on average and 145 to 185 MB of PSS (about 90 MB of it not reclaimable); sampling every 2 seconds and the other small-server settings cut the CPU cost by about 40 percent in a first test. See [Hardware requirements](../concepts/hardware-requirements.md).
- The service override removes setuid bits and capabilities from helper plugins, and unused plugins are disabled, so the daemon runs without privileged helpers.
- Alarms (warning and critical) go through the same Discord pipeline ([0007](0007-notification-pipeline.md)). The built-in reboot-detection alarm is not forwarded, because it follows every reboot and the boot notice already reports it.
- **Package trust.** The role pins the repository signing key by fingerprint (`monitoring_netdata_key_fingerprint`) and fails on any other key. Limit: no independent published fingerprint was found to compare against. What was verified is that the vendor's packaging code and its package host serve the same key. Both are controlled by the vendor, so the pin protects against a changed key, not against a compromise of the vendor. Re-check if the vendor ever documents a fingerprint, and leave the variable in place.

## How to reverse

Set `secure_vps_netdata_enabled: false`, run `apt remove netdata`, delete the repository file and key, remove the `netdata-notify` sudo rule, and delete the Netdata firewall rule with `ufw delete`.
