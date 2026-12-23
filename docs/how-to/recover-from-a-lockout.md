# Recover from a lockout

You cannot reach the server over SSH any more. Work down this page from the least to the most drastic step. Everything up to the rescue mode uses the provider console, which does not depend on SSH, the firewall or the tunnel.

## 0. First, rule out the simple causes

- Is the tunnel active on your device and does it show a recent handshake? See [Connect through the tunnel](connect-through-the-tunnel.md). Many "lockouts" are a tunnel that is not up.
- Did you change `accounts_key_from`, the keys or the login group recently?
- Are you in the middle of a first run? The access cutover keeps public SSH open until you confirm, and restores the previous SSH configuration by itself if you do not. Run `sudo secure-vps-access status` from any session that still works, or from the console. See [First run](../getting-started/first-run.md).
- Can you still reach your provider's panel? If not, use the provider's own account recovery first.

## 1. Use the provider console

Open the provider's web console (graphical or text) for the server. Log in as the administrator with the sudo password and become root:

```bash
sudo -i
```

The console is not affected by the SSH settings. The root account has no usable SSH access (that is intended), and whether root can log in at the console depends on whether a root password exists on your image; the administrator account always works if you set its password.

!!! note
    Browser consoles can mangle shifted characters when text is pasted or typed by automation. Type by hand, and avoid exotic symbols in the console password.

### Find the cause from the console

| Question | Command |
|---|---|
| Is the SSH configuration valid? | `sshd -t` |
| What does sshd actually enforce? | `sshd -T \| grep -E '^(allowgroups\|authorizedkeysfile\|authenticationmethods\|permitrootlogin\|passwordauthentication)'` |
| Is the account allowed in? | `id admin` (it must list `ssh-users`) |
| Is the key in place? | `ls -l /etc/ssh/authorized_keys/` and `cat /etc/ssh/authorized_keys/admin` |
| Is the tunnel up? | `systemctl status wg-quick@wg0` and `wg show` |
| What does the firewall allow? | `ufw status verbose` |
| Is sshd running? | `systemctl status ssh ssh.socket` |

### Common fixes

- **Key problem.** Put the public key line into `/etc/ssh/authorized_keys/<user>`. The directory and files must be owned by root; the file mode is `0644`. If the line starts with `from="..."`, that must be the address your device has inside the tunnel.
- **Group problem.** `usermod -aG ssh-users admin`.
- **Tunnel problem.** `systemctl restart wg-quick@wg0`, then `wg show`. Check UDP 51820 in the provider's network firewall if there is one.
- **Firewall problem.** `ufw status numbered`, then add the rule you need (for example `ufw allow in on wg0 to any port 22 proto tcp`). Only as a last resort `ufw disable`, fix the rules, then `ufw enable` straight away; while UFW is off, everything listening is exposed.
- **SSH configuration problem.** See the next section.

## 2. Undo the SSH hardening safely

The quickest way back, from the console, is the tool the cutover installed. It puts back the SSH configuration from before the last change of the hardening, checks it with `sshd -t`, reloads sshd and never touches the firewall:

```bash
sudo secure-vps-access rollback
```

The earlier configuration is recorded only when a run really changes the hardening. If there is nothing to go back to, the command says so and changes nothing. Then, or if you want to do it by hand, use the steps below.

!!! danger "Stay on the console: without the hardening file, sshd ignores the managed keys"
    The file also tells sshd to read the keys in `/etc/ssh/authorized_keys/`. Once it is gone, sshd looks in each account's `~/.ssh/authorized_keys` again, so the administrator's key stops working. This is also true after a rollback to the state before the first run.

The SSH hardening lives in one file, `/etc/ssh/sshd_config.d/00-hardening.conf`. Prefer fixing the one line that is wrong. If you need to take the whole file out of the picture, move it aside rather than deleting it, so you can put it back.

```bash
cd /etc/ssh/sshd_config.d
mv 00-hardening.conf 00-hardening.conf.off
mkdir -p /run/sshd  # on some systems it is missing after a reboot, until somebody connects
sshd -t && systemctl reload-or-restart ssh
```

sshd reads only files ending in `.conf`, so the renamed file is ignored. Always run `sshd -t` first: a reload with a broken configuration would leave sshd as it was, but a restart could leave it down.

!!! warning "Without the drop-in, the provider's defaults apply again"
    Those may allow password login or root login (cloud-init often ships one such file). Keep the window short, use it only to get a key or a group fixed, and restore the drop-in at once.

Restore:

```bash
cd /etc/ssh/sshd_config.d
mv 00-hardening.conf.off 00-hardening.conf
mkdir -p /run/sshd  # on some systems it is missing after a reboot, until somebody connects
sshd -t && systemctl reload-or-restart ssh
```

Then make the repair permanent where it belongs, in your variables, and run the baseline again. The baseline rewrites the drop-in from its template, so a hand edit that is not in the variables is overwritten.

## 3. Provider rescue mode

If the console does not work either (for example the root filesystem will not boot or the console is unusable), use the provider's **rescue mode**:

1. Check whether the provider's network firewall also applies in rescue mode. If it does, allow what you need first.
2. Boot the server into rescue mode and log in as the provider describes.
3. Find and mount the server's disk. The device name depends on your provider:

    ```bash
    lsblk
    mount <root-partition> /mnt
    ```

4. Edit files under `/mnt`, for example `/mnt/etc/ssh/sshd_config.d/00-hardening.conf` or `/mnt/etc/ssh/authorized_keys/admin`. Keep ownership and modes as they were (root-owned).
5. Unmount, turn rescue mode off in the panel and boot normally.

## 4. Last resort

- **Restore the provider snapshot** you took before the change. Note that many providers delete snapshots when you reinstall the server, so do not reinstall first.
- **Rebuild** from code. See [Rebuild or migrate to another host](rebuild-or-migrate-to-another-host.md). If you suspect the server itself was compromised, rebuild instead of repairing, and rotate every credential it could have seen.

## After you are back in

1. Reconcile: whatever you fixed by hand must also be fixed in your variables.
2. Run the baseline again and confirm `changed=0` on the second run.
3. Run the [verification](../getting-started/verify-and-reboot.md).
4. Find out why it happened; add a note to your own runbook.
