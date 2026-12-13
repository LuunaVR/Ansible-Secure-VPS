# Use the agent kill switch

!!! note "Only when you use the automation account"
    The `agent` account and this tool exist only if you turned the account on (`accounts_agent_enabled: true`). It is off by default, and nothing agent-specific is installed when it is off. Turning it off again revokes its key and sudo rule but keeps the account and its files.

The `agent` account exists for automation, for example a coding agent or a deployment tool. If you ever doubt it, one command cuts its access without touching anything else.

Run it from your own administrator account:

```bash
sudo agent-access status
sudo agent-access off
sudo agent-access on
```

## What `off` does

1. Moves the agent's SSH key file (`/etc/ssh/authorized_keys/agent`) and its sudo rule (`/etc/sudoers.d/agent`, if you enabled passwordless sudo) into a root-only stash, `/etc/agent-access/`.
2. Sets the account expiry in the past, which blocks key logins.
3. Terminates the account's live sessions and kills its remaining processes.
4. Writes a log line tagged `agent-access`, which the security watcher turns into an **Agent Access Revoked** message.

## What `on` does

Puts the key file and sudo rule back exactly as they were, checks the sudoers syntax with `visudo -c`, clears the account expiry and logs the restore (an **Agent Access Restored** message). If the sudoers check fails, the sudo rule is removed again and `on` stops with an error.

## What `status` shows

One line, for example:

```text
ssh key: present | sudo rule: present | account: active | live sessions: 0 | processes: 0
```

After `off`, the key and the sudo rule read `missing` and the account reads `expired`.

## Why it works this way

The switch deliberately does not lock or unlock the account's password. Unlocking an account that never had a password could leave it with an empty one. Expiring the account is reversible and cannot do that.

## Limits you must know

- **It is a lever, not a boundary against root.** If the agent already used its access to leave something persistent behind (a root-owned service, a changed file, an added key or account, a process started through sudo that detached before the kill), turning access off does not remove it.
- In that case restore a snapshot or rebuild the server, and rotate every credential the server could have seen. See [Rebuild or migrate to another host](rebuild-or-migrate-to-another-host.md).
- Processes started as root through sudo can survive if they detached before the kill. Check with `ps -ef` and reboot if in doubt.
- Run `agent-access` from your own account, not from an agent session.

## Running the baseline while access is off

A baseline run writes the agent's key file and, if enabled, the sudo rule again, because they are part of the declared state. The account expiry stays in place, so logins remain blocked, but the state is no longer what `on` expects. Finish the incident and run `agent-access on` (or decide to keep it off and change your variables) before you apply the baseline.

The verification will report `agent key file present` as failed while the key is in the stash; that is expected.

## Related

- The account and key settings are in [Configure](../getting-started/configure.md).
- Agent logins are reported by the security watcher; see [Notifications](../reference/notifications.md).
