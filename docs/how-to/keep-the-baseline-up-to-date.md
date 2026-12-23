# Keep the baseline up to date

You stay on the commit you pinned until you decide to move. Updating is a routine: bump the pin, preview, apply, verify, and keep a way back.

## Before you update

- Read the release notes of the version you are moving to (the releases page of the repository), especially any removed or renamed variable.
- Take a provider **snapshot** if your provider offers them. Many providers keep only a few, so keep one slot for exactly this.
- Keep console access and an open session, as for the first run.
- Make sure the current state is clean: run the verification and a baseline run that reports `changed=0`. If it does not, fix that first, otherwise you cannot tell what the update changed.

## 1. Bump the pin

Find the commit id of the new release tag:

```bash
git ls-remote --tags https://github.com/LuunaVR/Ansible-Secure-VPS.git
```

For an annotated tag, use the id on the line ending in `^{}`. Put it in `requirements.yml` and keep the tag name in a comment:

```yaml
collections:
  - name: https://github.com/LuunaVR/Ansible-Secure-VPS.git
    type: git
    version: <full commit id>   # v0.2.0
```

Reinstall over the old version:

```bash
sudo -i
```

In the root shell:

```bash
cd /opt/secure-vps
ansible-galaxy collection install -r requirements.yml -p collections --force
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-galaxy collection list luunavr.secure_vps
```

Check that the listed version is the one you expect. Compare the new `examples/host_vars.yml` with your variables for new settings; every variable has a default, but a new one may be worth setting.

## 2. Preview

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml --check
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.monitoring -e @host_vars.yml --check
```

The run checks your variables first. A newer release can check more, so it may stop at a value that an older one accepted; it names the variable, and nothing has been changed.

Read what would change and ask whether each change is expected for the release you read. Use `--check` without `--diff`, because rendered files may contain values from your environment.

!!! note
    Check mode is a preview, not proof. The real run and the verification decide.

## 3. Apply

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml
```

!!! warning "Confirm again if the SSH settings changed"
    If the update changed the SSH hardening, the run ends with a message that says so. The change reverts by itself after 10 minutes unless you confirm it, also on a server you confirmed before. Keep this session open, connect through the tunnel in a **new** terminal, and run `sudo secure-vps-access confirm` there. If the new session does not work, `sudo secure-vps-access rollback` in the open one goes back at once.

`sudo secure-vps-access status` shows whether a rollback is still waiting. Then apply the monitoring:

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.monitoring -e @host_vars.yml
```

New monitoring code restarts the watchers on its own. If you want a quiet window, see [Operate notifications](operate-notifications.md#pause-the-watchers-for-maintenance).

The first run after an update reports changes for every new or changed file. Run the baseline once more: this second run must report `changed=0`.

!!! note "Firewall rules from a pre-release build"
    Rules that an earlier build added carry no `secure-vps:` comment. A rule that is identical to one the baseline wants takes the comment on the next run and is managed from then on. Any other such rule is not managed: the baseline keeps it and reports the ones that allow access from anywhere, so delete the ones you do not need by hand. See [firewall rule ownership](../decisions/0014-firewall-rule-ownership.md).

!!! warning "If the run stops because the automatic rollback could not be armed"
    The SSH hardening was changed but the rollback timer could not be started, so the previous SSH configuration was put back and the run stopped. Your access is as it was before the run. Check `systemctl status secure-vps-access-rollback.timer` on the server, fix the cause, and run the baseline again.

## 4. Verify

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.verify -e @host_vars.yml
```

A newer release can also check more here, so a server that passed before can now fail a check. The usual causes are in [Verify and reboot](../getting-started/verify-and-reboot.md#common-failures-on-a-first-run).

If the update changed something that needs a reboot (a kernel setting, a unit), reboot and verify again, as in [Verify and reboot](../getting-started/verify-and-reboot.md). Send a test notification with `sudo vpsmon-notify test`.

## 5. Snapshot again

Once everything is green, replace the provider snapshot with a fresh one so your rollback point matches the new state. Keep the old pin in your notes until then.

## Roll back

- A bad update that left the host working: set `version` back to the previous commit, reinstall with `--force`, apply again. The roles are idempotent, so they converge to the older state; a file that a newer version added is not deleted, so review it.
- A bad update that broke access: use [Recover from a lockout](recover-from-a-lockout.md), or restore the snapshot.

## Keep the host's own packages updated too

The baseline does not replace OS updates. `unattended-upgrades` installs security updates; the daily digest tells you when updates are pending and when a **reboot is needed**. Reboot in a planned window and run the verification afterwards.
