# Ansible-Secure-VPS

Luuna's Ansible baseline for hardening, monitoring and verifying a fresh Linux VPS.

It ships as the Ansible collection `luunavr.secure_vps` and turns a new server into a locked-down, monitored host that you can rebuild from code. It knows nothing about what you will run on the server, so any workload fits on top.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/diagrams/overview-dark.png">
  <img src="docs/assets/diagrams/overview-light.png" alt="Your admin laptop sends encrypted traffic through the provider firewall and the server firewall into a WireGuard tunnel on your server, which leads to SSH access. The Secure VPS Baseline hardens SSH, configures the server firewall and installs the monitoring tools, which send alerts to your Discord channels. Your workload declares its ports to the server firewall. You can also log in to the provider console, which gives recovery access to the server.">
</picture>

## What you get

- **Private administration.** SSH accepts keys only, and the firewall lets it in through a private WireGuard tunnel only (or, if you choose no tunnel, key-only SSH rate limited by the firewall and fail2ban). A staged cutover keeps your current way in open until you have proven the new one, and rolls the SSH configuration back by itself if you never confirm.
- **A default-deny firewall** that owns the rules it adds, removes only those when they are no longer wanted, and never touches yours.
- **Hardened accounts, kernel, DNS and auditing**, with fail2ban that never bans your own tunnel. The dedicated automation account is optional and off by default.
- **Monitoring.** Optional Discord notifications for security events, reboots and a daily digest, an optional external heartbeat, a health check of the monitoring itself, and an optional local-only Netdata dashboard.
- **Verification.** A read-only check of about 60 points, following the features you selected, that tells you whether the host still matches the baseline.

## Quick start

1. Pin the collection to a release in your own `requirements.yml` (see [`examples/requirements.yml`](examples/requirements.yml)) and install it.
2. Describe your host in a variables file (see [`examples/host_vars.yml`](examples/host_vars.yml)).
3. Run the playbooks on the server in this order: `baseline`, `monitoring`, `verify`.

The full walkthrough starts at [`docs/getting-started/prerequisites.md`](docs/getting-started/prerequisites.md). Keep your provider's console open while you follow it: it is your way back in if a step goes wrong.

## Documentation

Start with the [documentation index](docs/index.md). The [variables](docs/reference/variables.md) and [roles](docs/reference/roles.md) references are generated from the role definitions, and the [decision records](docs/decisions/README.md) explain why the baseline looks the way it does.

## Status

Version 0.1.0. Tested end to end on a fresh Ubuntu 26.04 server at a provider (1 vCPU, 1 GB), with the distribution's ansible-core 2.20.1 run on the server itself, following the getting-started guide: the preview, the baseline, the confirmation through a real WireGuard tunnel from another machine, the monitoring playbook with Netdata, repeat runs that change nothing, and the verification passing all its checks. The automatic rollback was also seen restoring access on a real server. CI runs ansible-core 2.20.12 and applies the baseline to a GitHub runner for every pull request that touches it; 2.20.7 or newer is recommended. Other distributions, remote-controller mode and encrypted DNS on a real server are untested. [`docs/development/testing.md`](docs/development/testing.md) says exactly what has and has not been verified.

## Contributing and security

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request, and [`SECURITY.md`](SECURITY.md) for how to report a vulnerability privately.

## License

Ansible-Secure-VPS is free software under the [GNU Affero General Public License, version 3](LICENSE) (AGPL-3.0-only). You can use it, change it and share it, and you take it as it is: there is no warranty.

If you distribute it or a modified version, you must give recipients the complete source under the same licence. If you modify it and let other people interact with your modified version over a network, the AGPL also requires you to offer them its source.

Running the playbooks to configure your own or your clients' servers does not by itself put anything else on those servers under the AGPL. The licence covers this software and works based on it, and it applies to every fork. The software installs and configures other programs that keep their own licences, listed in the [third-party notices](THIRD_PARTY_NOTICES.md). This is a plain-language summary, not legal advice: the licence text is what counts.

Copyright (C) 2026 LuunaVR.
