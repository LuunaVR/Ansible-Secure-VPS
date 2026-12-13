# Ansible-Secure-VPS

An Ansible collection that turns a fresh Ubuntu VPS into a locked-down, monitored server, without locking you out on the way.

**[Documentation](https://luunavr.github.io/Ansible-Secure-VPS/)** · **[Get started](https://luunavr.github.io/Ansible-Secure-VPS/getting-started/prerequisites/)** · **[Releases](https://github.com/LuunaVR/Ansible-Secure-VPS/releases)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagrams/readme-overview-dark.png">
  <img src="docs/assets/diagrams/readme-overview-light.png" width="400" alt="Your admin laptop connects through a WireGuard tunnel to key-only SSH on your server. On the server, the Secure VPS Baseline hardens SSH and installs the monitoring tools, which send alerts to your Discord channels.">
</picture>

## What you get

- **A safe switch to the new access.** Your current way in stays open until you prove the new one works from a fresh session. If you don't confirm in time, the SSH changes roll back by themselves.
- **Private administration.** Key-only SSH, reachable through a private WireGuard tunnel.
- **A firewall that owns its rules.** It removes only the rules it added, and keeps and reports the rest.
- **Hardening.** Accounts, SSH, kernel settings, auditing, fail2ban and automatic security updates.
- **Monitoring.** Alerts for security events, boot and daily reports, an external heartbeat and optional Netdata.
- **Verification.** A read-only check that the server still matches your configuration.

It knows nothing about what you'll run on the server, so any workload fits on top.

## Requirements

- A fresh Ubuntu 26.04 VPS, with console access through your provider and SSH on port 22
- `ansible-core` 2.20 (2.20.7 or newer recommended), run on the server itself

## Getting started

Follow the **[getting-started guide](https://luunavr.github.io/Ansible-Secure-VPS/getting-started/prerequisites/)**. In short: pin the collection in your `requirements.yml`, describe your host in a variables file, then run the `baseline`, `monitoring` and `verify` playbooks on the server. Keep your provider's console open while you do: it's your way back in if a step goes wrong.

## Status

Version 0.1.0, tested end to end on a fresh Ubuntu 26.04 server, including the automatic rollback. CI applies the baseline to a fresh runner for every change to the roles. Other distributions, running from a separate controller and encrypted DNS on a real server are untested. The [testing page](https://luunavr.github.io/Ansible-Secure-VPS/development/testing/) lists exactly what has been verified.

## Contributing and security

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request, and [`SECURITY.md`](SECURITY.md) for how to report a vulnerability privately.

## License

Ansible-Secure-VPS is free software under the [GNU Affero General Public License, version 3](LICENSE) (AGPL-3.0-only), with no warranty. If you distribute it or a modified version, or let others use a modified version over a network, the AGPL requires you to offer them its source.

Running the playbooks to configure your own or your clients' servers does not by itself put anything else on those servers under the AGPL. The programs it installs keep their own licences, listed in the [third-party notices](THIRD_PARTY_NOTICES.md). This is a plain-language summary, not legal advice: the licence text is what counts.

Copyright (C) 2026 LuunaVR.
