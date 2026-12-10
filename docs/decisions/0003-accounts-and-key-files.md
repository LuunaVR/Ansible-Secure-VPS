# 0003 Accounts and Key Files

## Decision

Two named accounts, separate groups for SSH login and for `su`, and SSH keys stored only in root-owned files.

- The administrator account has sudo with a password and may use `su`.
- The automation account may log in over SSH and has no sudo by default. Permanent passwordless sudo is an option that must be enabled deliberately.
- Key files live in a root-owned directory (default `/etc/ssh/authorized_keys/<account>`), and sshd is told to read keys only from there. Each key can carry a `from="<tunnel address>"` restriction.
- Root SSH login is off (see [0001](0001-key-only-ssh.md)).

## Context

Keys in a home directory can be changed by that account, so anything that compromises the account can plant a second key and keep access. Provider tools may also push keys into root's or a user's home directory. Automation needs its own identity so its actions can be told apart from yours, audited and switched off.

## Reasoning

- Root-owned key files mean a compromised account cannot add its own key, and provider key pushes are irrelevant.
- The `from=` restriction ties a stolen key to your tunnel address.
- Separate accounts make the audit log readable: the original login stays attached to every command, even through sudo.
- Permanent passwordless sudo for automation is an accepted, documented risk, not a default. When enabled, the controls are the tunnel-bound key, audit logging, the security watcher, snapshots before larger changes, and the `agent-access` kill switch, which revokes the key, the sudo rule and live sessions at once and restores them exactly. It is a lever, not a boundary against an attacker who already has persistent root: in that case restore a snapshot or rebuild.
- The sudo rule is validated with `visudo` before it is installed.

## How to reverse

Delete the key files and the accounts (or set `accounts_agent_passwordless_sudo: false` and remove `/etc/sudoers.d/<automation account>`). To let users manage their own keys again, change `AuthorizedKeysFile` in the SSH drop-in. Removing the roles does not delete accounts you want to keep.
