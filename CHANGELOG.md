# Changelog

All notable changes are listed here, newest first. Sections: Added, Updated, Fixed, Removed.

## 0.1.1

### Added

- An interactive setup page on the documentation site. It builds your variables file and the commands to run, entirely in the browser: nothing you type is sent anywhere or saved.

### Updated

- The README and the documentation front page were reworked, with a simpler overview diagram.
- On the setup page, the Discord webhook links and the heartbeat link are hidden on screen until you choose Show Links (Copy always copies the real value), Netdata and Encrypted DNS start off, and the Verify step says what a good result looks like and how to see withheld details.

### Fixed

- The setup page did not write `secure_vps_tunnel_subnet`, so the first run stopped at the input checks on the WireGuard path.
- The security watcher and the daily report could be misled by a user name sent to sshd: a name that looked like another log line could turn a refused login into an admin login, or make an outside attempt look like it came from the tunnel. Messages are now matched only from the start of the line, and the source is the last address on it.
- User names and addresses from outside are shown as inline code in Discord, so they cannot appear as links or formatting, and are cut to 64 characters.
- Failed and refused logins by names that are not your accounts now share one alert group, so a scan that tries many names sends one message with a Repeats count. Alert records older than a week are dropped and no more than 500 are kept.

## 0.1.0

The first release.

### Added

- The `luunavr.secure_vps` Ansible collection for a fresh Ubuntu 26.04 VPS: the `baseline`, `monitoring` and `verify` playbooks and the roles behind them. It runs on the server itself (local mode) and needs ansible-core 2.20; 2.20.7 or newer is recommended.
- Checks of the inputs and the host before anything changes (`preflight`): supported system, sshd on port 22, account and group names, a private `/24` tunnel network that no other interface uses, well-formed and unique peers, the WireGuard port and interface name, an address-only key restriction and the interface for encrypted DNS. Failure messages name the variable and never print its value.
- A preview run (`--check`) that works on a fresh host.
- An administrator account with key-only SSH, and an optional automation account (`accounts_agent_enabled`, off by default). Each public key is checked to be a single OpenSSH public key line before anything changes.
- A staged access cutover with an automatic rollback. A temporary public SSH rule stays until you run `sudo secure-vps-access confirm` from a new session through the tunnel, the key source restriction is applied only after that, and SSH hardening that is not confirmed in time (10 minutes by default, `access_cutover_confirm_minutes`) is rolled back to the previous SSH configuration. The rollback never touches the firewall.
- The administrator chooses their sudo password during `sudo secure-vps-access confirm`, so nothing has to be prepared on your computer. Until then a narrow sudo rule lets the administrator run only `confirm` and `status` without a password; confirming removes it. `status` shows the server's WireGuard public key for your device.
- A private WireGuard administrator network (`wireguard_bootstrap`). Without it (`secure_vps_wireguard_manage: false`), SSH stays reachable with key-only login, rate limited by the firewall and fail2ban.
- A UFW firewall that owns its rules: every rule it adds is marked `secure-vps:`, only marked rules are ever removed, rules it does not own are kept and reported, every wanted rule is checked to exist before UFW is enabled, and IPv6 filtering is on.
- SSH hardening, `su` restricted to one group, kernel hardening settings (also corrected when changed at runtime), audit rules including the 32-bit system-call interface on x86_64 and aarch64 (`auditd_cover_32bit`, `auditd_extra_watches`), fail2ban, chrony, unattended-upgrades and sysstat tuning.
- The setuid bit removed from `/usr/bin/ntfs-3g` (shipped that way by Ubuntu 26.04 images) while the tool stays installed (`base_packages_setuid_removed`).
- Optional encrypted DNS (`dns_dot`), checked with a real lookup after a change and rolled back if names stop resolving.
- Monitoring: a security watcher, boot and daily digest reports, an external heartbeat, a health check of the monitoring services and optional filesystem-freeze alerts. Discord and the heartbeat are optional and can be added later. A failed alert delivery is retried, not lost.
- Optional Netdata, listening on the tunnel or on loopback only, with a pinned repository key, a restricted alarm script and resource controls for small servers (`monitoring_netdata_update_every`, `monitoring_netdata_tier0_retention_size`, `monitoring_netdata_cpu_quota`, `monitoring_netdata_memory_high`, `monitoring_netdata_memory_max`, `monitoring_netdata_go_d_modules`).
- A verification playbook that checks the whole baseline against your configuration, prints `SKIP` for what is not enabled or not configured yet, and redacts addresses and names by default.
- Documentation: getting started, how-to guides, a variables and roles reference with a JSON schema generated from each role's argument specification, concepts including measured hardware requirements, decision records 0001 to 0014, and diagrams for light and dark pages.
- Repository safeguards: git hooks, a privacy and secret scanner, and CI that runs the tests and an end-to-end run of the baseline on a GitHub runner.
- The GNU Affero General Public License, version 3 only (AGPL-3.0-only), with the unmodified licence text.
