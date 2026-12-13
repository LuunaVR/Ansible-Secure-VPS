# Ansible-Secure-VPS

`luunavr.secure_vps` is an Ansible collection that turns a fresh Ubuntu VPS into a locked-down, monitored server, without locking you out on the way. It runs on the server itself, and leaves room for any workload on top.

[Set up your server](setup.md){ .md-button .md-button--primary }

<div class="diagram" markdown>
[![Your admin laptop connects through a WireGuard tunnel to key-only SSH on your server. On the server, the Secure VPS Baseline hardens SSH and installs the monitoring tools, which send alerts to your Discord channels.](assets/diagrams/readme-overview-light.png){ width="400" }](assets/diagrams/readme-overview-light.png){ .diagram-light }
[![](assets/diagrams/readme-overview-dark.png){ width="400" }](assets/diagrams/readme-overview-dark.png){ .diagram-dark aria-hidden="true" tabindex="-1" }
</div>

## What you get

- **A safe switch to the new access.** Your current way in stays open until you prove the new one works. If you don't confirm in time, the SSH changes roll back by themselves.
- **Private administration.** Key-only SSH, reachable through a private WireGuard tunnel.
- **A firewall that owns its rules.** It removes only the rules it added, and keeps and reports the rest.
- **Hardening.** Accounts, SSH, kernel settings, auditing, fail2ban and automatic security updates.
- **Monitoring.** Alerts for security events, boot and daily reports, an external heartbeat and optional Netdata.
- **Verification.** A read-only check that the server still matches your configuration.

## Prefer to read?

- [Getting started guide](getting-started/prerequisites.md): the same steps as the setup page, with the reasons.
- [How-to guides](how-to/connect-through-the-tunnel.md): everyday tasks, such as connecting, adding a device or recovering from a lockout.
- [Reference](reference/variables.md): every setting, check and command.
- [Concepts](concepts/overview.md): how the baseline works and why.
- [Compatibility](reference/compatibility.md): what is supported and tested.

Report problems on the [issue tracker](https://github.com/LuunaVR/Ansible-Secure-VPS/issues).
