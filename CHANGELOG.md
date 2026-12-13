# Changelog

All notable changes are listed here, newest first. Sections: Added, Updated, Fixed, Removed.

## Unreleased

### Added

- A staged access cutover with an automatic rollback. The first run no longer closes the way you are using: a temporary public SSH rule stays until you run `sudo secure-vps-access confirm` from a new session through the tunnel, the key source restriction is applied only after that, and a changed SSH hardening that is not confirmed in time (10 minutes by default, `access_cutover_confirm_minutes`) is rolled back to the previous SSH configuration (the firewall is never touched).
- The administrator chooses their sudo password during `sudo secure-vps-access confirm`, so nothing has to be prepared on your computer. Until then a narrow sudo rule lets the administrator run only `confirm` and `status` without a password; confirming removes it. `status` also shows the server's WireGuard public key for your device.
- A `preflight` role that checks the inputs and the host before anything changes: supported system, sshd on port 22, account and group names, a private `/24` tunnel network that no other interface uses, well-formed and unique peers, the WireGuard port and interface name, an address-only key restriction, the interface for encrypted DNS. Failure messages name the variable and never print its value.
- A `base_packages` role that installs and starts fail2ban, chrony and unattended-upgrades, which the verification expects, and removes the setuid bit from `/usr/bin/ntfs-3g` (shipped that way by Ubuntu 26.04 images) while keeping the tool installed (`base_packages_setuid_removed`).
- Without the WireGuard tunnel (`secure_vps_wireguard_manage: false`), SSH stays reachable with key-only login, rate limited by the firewall and fail2ban; Netdata listens on loopback only.
- A health check (`vpsmon-health`, component `health`) that reports on the system channel when a monitoring service is not running, independent of the security watcher and of the heartbeat.
- A dedicated `vpsmon-netdata-notify` command for Netdata's alarm script, restricted to the system channel and Netdata-specific problem keys.
- Audit rules for the 32-bit system-call interface on x86_64 and aarch64 (`auditd_cover_32bit`), and `auditd_extra_watches` for your own paths.
- Verification checks for the administrator's key and sudo password, the cutover, IPv6 in UFW, stale tunnel rules, unexpected public exposure and the sysstat units; `SKIP` lines for what is not enabled or not configured yet.
- Decision records 0013 (staged access cutover) and 0014 (firewall rule ownership), the Docker and UFW warning in the service guide, and warning and danger admonitions for the lockout-critical steps.
- A rendered-output check for the documentation site (`tools/check_site.py`, run by CI) and a safe unpacking tool for the site archive (`tools/unpack_site.py`).
- An untracked `local/forbidden-terms.txt` for terms that must never be published but are themselves private.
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
- The automation (`agent`) account is now opt-in (`accounts_agent_enabled`, off by default): when it is off no account, key, sudo rule or kill switch is created, and turning it off revokes access without deleting the account.
- The administrator's public key is required on a fresh host and is also checked with `ssh-keygen`; an empty value only keeps an existing, valid managed key.
- The firewall owns its rules: every rule it adds is marked `secure-vps:`, obsolete managed rules (a changed port, a removed service, the temporary SSH rule) are removed, rules it does not own are kept and reported, and IPv6 filtering is switched on. A pre-release rule that is identical to a wanted one takes the mark on the next run; any other unmarked rule is not managed.
- The verification knows your declared services, follows the features you selected, and no longer tells you to turn failures off for a valid configuration.
- Discord and the heartbeat are optional and can be added later without crashes, repeated warnings or misleading verification failures.
- Netdata's repository key must be exactly the pinned key (a second primary key now fails, and the key and repository entry are removed), and Netdata's alarm script uses the restricted `vpsmon-netdata-notify`.
- Encrypted DNS is checked with a real lookup after a change and rolled back (for that run's change only) if names stop resolving.
- The documentation website publishes in two stages: a read-only job installs the hash-pinned generator and builds, and the only job that can write installs nothing, verifies the archive's digest, unpacks it safely, scans it and pushes to `pages`. The Zensical requirements are pinned with the sha256 of every file.
- The commit-format workflow runs for pushes to `main` only, so pull requests from contributors are not held to the maintainer's personal Git rules; a commit GitHub created for a merged pull request is not judged on identity in that report. CI no longer checks commit messages at all: the message rule is enforced by the local hooks, and only the maintainer merges into `main`.
- The audit rules file is now a template; its deployment-specific path and wording are gone.

### Fixed

- Fenced code blocks on the documentation website rendered as one wrapped line of inline code (no line breaks, no copy button). The Markdown extensions that parse fences are now enabled, and CI checks the rendered pages.
- Diagrams now follow the website's light/dark toggle instead of the operating system's setting, and stay readable on a phone.
- The placeholder commit id in `examples/requirements.yml` is quoted (YAML read it as a number, and YAML lint rejected it).
- The privacy scanner's policy no longer carries state from one scan to the next in the same process, which made a scanner test fail on CI.
- An empty administrator key no longer locks everyone out: the run stops before changing anything.
- The first run no longer closes public SSH before the tunnel is proven.
- The digest and Netdata no longer hard-code the interface name `wg0`.
- The security watcher and the other monitors no longer crash or repeat a warning on every event when no webhook is configured yet.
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
- The commit-format check skips Dependabot's own pull-request commits.
- The CI and docs workflows print the Python and tool versions they run with.
