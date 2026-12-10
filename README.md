# Ansible-Secure-VPS

Luuna's Ansible baseline for hardening, monitoring and verifying a fresh Linux VPS.

It ships as the Ansible collection `luunavr.secure_vps` and turns a new server into a locked-down, monitored host that you can rebuild from code. It knows nothing about what you will run on the server, so any workload fits on top.

## What you get

- **Private administration.** SSH accepts keys only, and the firewall lets it in through a private WireGuard tunnel only.
- **A default-deny firewall** that only adds rules it knows about and never removes yours.
- **Hardened accounts, kernel, DNS and auditing**, with fail2ban that never bans your own tunnel.
- **Monitoring.** Discord notifications for security events, reboots and a daily digest, an external heartbeat, and an optional local-only Netdata dashboard.
- **Verification.** A read-only check of about 56 points that tells you whether the host still matches the baseline.

## Quick start

1. Pin the collection to a release in your own `requirements.yml` (see [`examples/requirements.yml`](examples/requirements.yml)) and install it.
2. Describe your host in a variables file (see [`examples/host_vars.yml`](examples/host_vars.yml)).
3. Run the playbooks on the server in this order: `baseline`, `monitoring`, `verify`.

The full walkthrough starts at [`docs/getting-started/prerequisites.md`](docs/getting-started/prerequisites.md). Keep your provider's console open while you follow it: it is your way back in if a step goes wrong.

## Documentation

Start with the [documentation index](docs/index.md). The [variables](docs/reference/variables.md) and [roles](docs/reference/roles.md) references are generated from the role definitions, and the [decision records](docs/decisions/README.md) explain why the baseline looks the way it does.

## Status

Version 0.1.0. Tested on Ubuntu 26.04 with ansible-core 2.20.1 on a server (CI runs 2.20.12; use 2.20.7 or newer), run on the server itself. Other distributions and remote-controller mode are untested. The CI, docs and commit-format workflows have run on GitHub; the convergence workflow, the VM-level test, ansible-lint and the clean-install CI job have not completed yet: [`docs/development/testing.md`](docs/development/testing.md) says exactly what has and has not been verified.

## Contributing and security

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request, and [`SECURITY.md`](SECURITY.md) for how to report a vulnerability privately.

## License

Ansible-Secure-VPS is free software under the [GNU Affero General Public License, version 3](LICENSE) (AGPL-3.0-only). You can use it, change it and share it, and you take it as it is: there is no warranty.

If you distribute it or a modified version, you must give recipients the complete source under the same licence. If you modify it and let other people interact with your modified version over a network, the AGPL also requires you to offer them its source.

Running the playbooks to configure your own or your clients' servers does not by itself put anything else on those servers under the AGPL. The licence covers this software and works based on it, and it applies to every fork. The software installs and configures other programs that keep their own licences, listed in the [third-party notices](THIRD_PARTY_NOTICES.md). This is a plain-language summary, not legal advice: the licence text is what counts.

Copyright (C) 2026 LuunaVR.
