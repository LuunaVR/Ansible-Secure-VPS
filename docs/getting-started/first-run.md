# First run

The safe order for the first run on a fresh host. The baseline changes how you log in, so the order matters more than the speed.

!!! warning "Keep two ways in"
    Keep your provider's console available and keep one SSH session open until the very end of this page. The console works without SSH, the firewall or the tunnel; it is your way back in if something goes wrong.

## How the first run keeps you connected

The baseline does not close the way you are using now until you have proven the new one:

1. **Public SSH stays reachable** while the cutover is unconfirmed, if it was reachable before (a fresh image with no firewall, or a firewall rule for SSH). The firewall keeps one temporary rule for it, marked `secure-vps: transitional ssh`.
2. **The key source restriction is not applied yet.** `accounts_key_from` only takes effect after you confirm, so a restriction can never lock out a path that was not proven.
3. **Your administrator key is checked first.** The run stops before changing anything if the administrator's public key is missing or invalid, because the SSH hardening makes sshd read keys only from the root-owned key files.
4. **A changed SSH hardening reverts by itself.** If the run changed the SSH configuration and you do not confirm within the confirmation window (10 minutes by default), the previous SSH configuration is restored automatically. Only the SSH configuration is restored: the firewall is never touched, so a rollback cannot reopen public SSH.

You finish the cutover yourself in step 4, from a **new** SSH session through the tunnel, with `sudo secure-vps-access confirm`.

<div class="diagram" markdown>
[![On your server, a baseline run adds a temporary SSH rule, hardens SSH and starts a rollback timer. If the confirmation window expires, the previous SSH configuration is restored. From your admin laptop you open a new session and confirm access, which removes the temporary rule and cancels the rollback.](../assets/diagrams/staged-cutover-light.png){ width="542" }](../assets/diagrams/staged-cutover-light.png){ .diagram-light }
[![](../assets/diagrams/staged-cutover-dark.png){ width="542" }](../assets/diagrams/staged-cutover-dark.png){ .diagram-dark aria-hidden="true" tabindex="-1" }
</div>

!!! warning "If the run stops because the automatic rollback could not be armed"
    The SSH hardening was changed but the rollback timer could not be started, so the previous SSH configuration was put back and the run stopped. Your access is as it was before the run. Check `systemctl status secure-vps-access-rollback.timer` on the server, fix the cause, and run the baseline again.

!!! note "Status of this mechanism"
    The staged cutover and its rollback are covered by tests that run the tool against simulated system commands. They have not yet been run on a real server, so treat the first run as supervised: console open, snapshot taken.

## Before you start

- [ ] You have console access to the server and you have tested that you can log in at it.
- [ ] You took a provider snapshot, if your provider offers them.
- [ ] You have an SSH session to the server open. The run reloads sshd rather than restarting it, so established sessions keep working.
- [ ] Your `host_vars.yml` contains your administrator **public key** (required), your tunnel peer(s) and the settings from [Configure](configure.md).
- [ ] If your provider has a network firewall, UDP 51820 (the WireGuard port) is allowed there.

## 1. Preview with check mode

Run as root from your working directory, with the collection path exported (see [Install the collection](install-the-collection.md)):

```bash
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml --check
```

Use `--check` without `--diff`: rendered files can contain values from your environment, and diff output would print them.

!!! note
    Check mode is a preview, not proof. On a brand-new host a few tasks need a package that a preview does not install (for example `auditd`); they show a red `fatal` line followed by `...ignoring`, which is expected. What counts in the preview is `failed=0` in the `PLAY RECAP`; after that, the changed results of a real run and the verification.

## 2. Apply

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml
```

The first thing the run does is check your inputs and the host (the `preflight` role), and it stops with a plain message, without changing anything, if something is wrong: an unsupported system, an sshd that does not listen on port 22, an invalid account name, a tunnel network that is not a private `/24`, a malformed peer, a missing administrator key. Fix the variable and run again; every task is safe to repeat.

When it ends, look at the `PLAY RECAP`: `failed=0` and `unreachable=0` is what you want. The last message tells you the cutover is still pending, which is expected at this point.

If you run as a normal user rather than root, add `--ask-become-pass`; the playbooks use sudo.

## 3. The administrator password
There is nothing to do now. The administrator account is created without a password, and `sudo` asks for one, so `sudo secure-vps-access confirm` asks you to choose it in the next step, in your own terminal session on the server. Until the cutover is confirmed, a narrow sudo rule lets the administrator run only `secure-vps-access confirm` and `secure-vps-access status` without a password; `confirm` removes that rule. Nothing has to be prepared on your device, and no root session has to stay open.

The password is used for `sudo` and for the console, not for SSH (password login over SSH is off). Choose a long passphrase.

## 4. Prove the tunnel and confirm

Do this from your own device, in a **new** terminal, while your first SSH session is still open:

1. Put the server's public key (shown by `sudo secure-vps-access status` on the server, which the administrator can run without a password until the cutover is confirmed) and its endpoint into the WireGuard tunnel on your device and activate it. See [Connect through the tunnel](../how-to/connect-through-the-tunnel.md) for the client configuration.
2. Check that a handshake happened:

   ```bash
   sudo wg show
   ```

   On the server, your peer should show a recent `latest handshake`.
3. Connect through the tunnel, check that sudo works, and confirm:

   ```bash
   ssh admin@10.0.0.1
   sudo secure-vps-access confirm
   ```

`confirm` checks that you are the administrator, running through sudo in a real terminal session that came in through the tunnel network (and from an address your key restriction allows). If it refuses, it says why and changes nothing; fix that and run it again. When it succeeds it:

- asks you to choose the administrator's password (twice), if the account has none yet;
- removes the temporary public SSH rule, so public SSH is closed;
- applies the key source restriction (`accounts_key_from`), if you set one;
- cancels the automatic rollback and records that the cutover is done.

`sudo secure-vps-access status` shows where things stand at any time.

!!! danger "If you cannot confirm"
    Do not close your first SSH session and do not delete firewall rules by hand. Use [Connect through the tunnel](../how-to/connect-through-the-tunnel.md) to troubleshoot. If you give up, `sudo secure-vps-access rollback` (or the console) restores the previous SSH configuration at once; otherwise it happens by itself when the window ends. See [Recover from a lockout](../how-to/recover-from-a-lockout.md).

## 5. Run it again to prove idempotence

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml
```

The second run must report `changed=0`, and it no longer prints the pending message. Anything that changes again is a sign of drift or of a setting that is being overwritten by something else; investigate before you go on.

The firewall keeps every rule it added marked with a `secure-vps:` comment, and removes only such rules, and only when they are no longer wanted. Rules you added yourself, for example a `ufw allow 22/tcp` you made earlier, are never removed. If one of them still allows SSH from anywhere, the run reports how many such rules exist and the verification flags them; delete them yourself with `ufw status numbered` and `ufw delete`, highest number first.

Finally, confirm that port 22 from the public side is closed (from a machine outside the tunnel, a connection attempt should time out) and that your tunnel connection still works.

## What changed on the host

| Area | What the baseline did |
|---|---|
| Checks | Validated the inputs and the host before changing anything (`preflight`). |
| Packages | Installed `fail2ban`, `chrony` and `unattended-upgrades` and made sure they run. |
| Access cutover | Installed `secure-vps-access` and the units behind its automatic rollback; recorded the state under `/var/lib/secure-vps`. |
| Accounts | Created the login group, the `su` group and the administrator (sudo, SSH and `su` groups); wrote its root-owned key file after checking the key. The automation (`agent`) account only if you turned it on. |
| SSH | Installed `/etc/ssh/sshd_config.d/00-hardening.conf` (key-only, group allow-list, no root login) and reloaded sshd. On cloud-init hosts, stopped cloud-init from re-enabling password login. |
| `su` | Limited `su` to members of the `su` group. |
| Kernel | Added `/etc/sysctl.d/60-hardening.conf`. |
| DNS | Only if enabled: strict DNS-over-TLS through systemd-resolved, checked with a real lookup and rolled back if names stop resolving. |
| Auditing | Installed auditd with a focused rule set and log rotation limits. |
| fail2ban | Added the tunnel network to its ignore list. |
| WireGuard | Installed `wireguard-tools`, created `/etc/wireguard/wg0.conf` once, enabled `wg-quick@wg0`. |
| sysstat | One averaged sample per minute, 28 days kept. |
| Firewall | Default deny incoming, allow outgoing, IPv6 filtering on, WireGuard port open, SSH on the tunnel interface only (rate limited without a tunnel), plus rules for your declared services. Every rule it adds is marked `secure-vps:`. |

Every file, owner and mode is listed in [Commands and files](../reference/commands-and-files.md).

Next: [Verify and reboot](verify-and-reboot.md).
