# Third-party notices

Ansible-Secure-VPS is licensed under the [AGPL-3.0-only](LICENSE). This page lists the software that the project installs, configures or uses, and how it relates to that licence. None of the software below is copied into this repository, and each piece stays under its own licence, which the AGPL does not change. Check the current licence of each project before you redistribute anything.

## How compatibility was assessed

The AGPL-3.0 restricts combining its code with code under terms that add conditions it does not allow. That matters only when programs are combined into one work (linked, copied or merged). Here:

- The roles and playbooks run Ansible and call other programs by name at run time (`ufw`, `wg`, `systemctl`, `apt`). They do not copy, link or bundle them.
- Ansible's own modules are used through its public interfaces as every collection does. GPL-3.0-or-later and AGPL-3.0 are compatible with each other in any case.
- The packages below are installed on your server from your distribution's or the vendor's package repositories, not distributed by this project. Installing and configuring a program is not combining it with this project.
- The configuration files, templates and scripts in this repository are written for this project. No file is a copy of an upstream file, and the repository contains no third-party source code.
- Programs under GPL-2.0-only are only executed, never combined with project code, so their licence terms do not conflict with the AGPL.

This is an engineering assessment, not legal advice. If you build a product that incorporates this software or any of the programs below, check the terms yourself.

## Software the roles install or configure on the server

Installed from the distribution's package repositories unless noted.

| Software | Used for | Licence | Relationship |
|---|---|---|---|
| OpenSSH | Key-only remote access | BSD-style | Configured, not incorporated |
| UFW | Host firewall | GPL-3.0-or-later | Invoked, not incorporated |
| WireGuard (tools and kernel module) | Private administration tunnel | GPL-2.0 | Invoked, not incorporated |
| fail2ban | Brute-force banning | GPL-2.0-or-later | Configured, not incorporated |
| auditd | Local audit logging | GPL-2.0-or-later | Configured, not incorporated |
| systemd, systemd-resolved | Services, timers, DNS over TLS | LGPL-2.1-or-later | Configured, not incorporated |
| sysstat | Resource history | GPL-2.0-or-later | Configured, not incorporated |
| chrony, unattended-upgrades | Time synchronisation and automatic security updates | GPL-2.0 | Configured, not incorporated |
| Netdata | Optional local-only dashboard | GPL-3.0-or-later; the dashboard package has its own licence | Installed from the vendor's repository (its signing key fingerprint is pinned in the role); not distributed by this project |

## Software used to build, test and check the project

These run on a developer's machine or in CI. They are not distributed with the collection.

| Tool | Used for | Licence |
|---|---|---|
| ansible-core | Running the roles and playbooks | GPL-3.0-or-later |
| ansible-lint | Static checks of the roles | MIT |
| yamllint | YAML checks | GPL-3.0 |
| PyYAML | Reading YAML in the repository tools | MIT |
| Gitleaks | Secret scanning | MIT |
| actionlint | Workflow checks | MIT |
| ShellCheck | Shell script checks | GPL-3.0-or-later |
| Mermaid | Rendering diagrams | MIT |
| Zensical | Documentation site generator (preferred) | MIT |
| MkDocs and Material for MkDocs | Documentation site generator (fallback) | BSD-2-Clause and MIT |

The collection's own Python code (the notification agent and the repository tools) uses only the Python standard library (PSF licence) and PyYAML.

## Diagram images

The diagram images are rendered from this project's own Mermaid sources by the Mermaid library. They contain rendered text only and no third-party artwork.
