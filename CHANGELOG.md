# Changelog

All notable changes are listed here, newest first. Sections: Added, Updated, Fixed, Removed.

## Unreleased

### Added

- Netdata resource controls for small servers: `monitoring_netdata_update_every`, `monitoring_netdata_tier0_retention_size`, `monitoring_netdata_cpu_quota`, `monitoring_netdata_memory_high`, `monitoring_netdata_memory_max` and `monitoring_netdata_go_d_modules`. The defaults keep the previous behaviour.
- Documentation: hardware requirements with measured per-component cost, and a small-server tuning how-to.
- The accounts role checks the administrator and automation public keys before it changes anything: each must be a single OpenSSH public key line (not a private key, not a key with options).
- Generated-site support in the privacy scanner and the docs workflow: a `pages` branch of generated static files, scanned with the main checkout's policy and private values, and updated by the publish job after a push to `main`.
- The `luunavr.secure_vps` Ansible collection: baseline, monitoring and verification playbooks and the roles behind them.
- The reference generator that builds the variables schema and the variables and roles references from the role definitions.
- Documentation: getting started, how-to guides, reference, concepts, decision records and diagrams.
- Repository enforcement: git hooks, a privacy and secret scanner, a commit-message rule and CI.
- The GNU Affero General Public License, version 3 only (AGPL-3.0-only), with the unmodified licence text.

### Updated

- CI now pins ansible-core 2.20.12 (was 2.20.1), which includes the fix for CVE-2026-11332 in `ansible-galaxy role install`. The collection never installs roles; the documentation recommends 2.20.7 or newer.

### Fixed

- A failed alert delivery is no longer recorded as sent, so the alert is retried instead of being lost.
- The verification and the security watcher accept an OpenSSH that runs as `ssh.service` as well as one that is socket-activated.
- The verification and the security watcher no longer report a DHCP client's `udp:68` listener as unexpected when `secure_vps_extra_public_listeners` declares it.
- `wg0.pub` is created and kept at mode `0600` like the other WireGuard files, including on hosts that already had it.
- The baseline corrects kernel settings that were changed at runtime after the file was written, not only the file.
- A preview run (check mode) on a fresh host no longer fails on tasks that need packages the run would install.
- Sensitive tasks do not print their values in any verbosity, and the verification redacts addresses and names by default.
- fail2ban is enabled and running after a baseline run; a stopped service used to stay stopped.
- The collection build no longer ships the repository's own `.ansible` cache folder.
- ansible-lint passes at the production profile and is now an enforced CI step.
- The verification's firewall check now also flags an allow-in rule bound to a public interface (for example `on eth0`), not only rules without an interface. Unknown rules are still preserved, never deleted.
- The documentation site no longer loads web fonts from a third party.
- The collection build no longer ships the repository's own `templates/` folder (only the roles' templates ship).
- The commit-format check skips Dependabot's own pull-request commits (the squash-merge message is checked on push instead).
- The CI and docs workflows print the Python and tool versions they run with.
