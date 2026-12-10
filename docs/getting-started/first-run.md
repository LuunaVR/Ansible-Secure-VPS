# First run

The safe order for the first run on a fresh host. The baseline changes how you log in, so the order matters more than the speed.

## Before you start

- [ ] You have console access to the server and you have tested that you can log in at it.
- [ ] You took a provider snapshot, if your provider offers them.
- [ ] You have an SSH session to the server open, and you will not close it until the end of this page. The run reloads sshd rather than restarting it, so established sessions keep working.
- [ ] Your `host_vars.yml` contains your administrator public key, your tunnel peer(s) and the settings from [Configure](configure.md).
- [ ] If your provider has a network firewall, UDP 51820 (the WireGuard port) is allowed there.

Two things about the existing login path are worth knowing before you apply:

1. **The baseline never removes firewall rules it does not know about.** A public SSH rule that exists today stays in place until you delete it yourself (step 6). If UFW is **inactive** on your fresh image, the run enables it with only the WireGuard port and SSH on the tunnel interface, so new public SSH connections stop working as soon as the run finishes. Your current session survives.
2. **sshd afterwards accepts only keys from `/etc/ssh/authorized_keys/<user>` for members of the login group.** That is the administrator and the `agent` account, not any account that existed before. If you want a public fallback while you test the tunnel, run `ufw allow 22/tcp` first, and set `accounts_key_from: ""` for this first run (you tighten it in step 6).

## 1. Preview with check mode

Run as root from your working directory, with the collection path exported (see [Install the collection](install-the-collection.md)):

```bash
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml --check
```

Use `--check` without `--diff`: rendered files can contain values from your environment, and diff output would print them.

> **Note:** Check mode is a preview, not proof. On a brand-new host it can stop at a task that needs a tool a preview does not install (for example `ufw` or `wg`). If that happens, install the four packages first with `apt-get install -y ufw wireguard-tools auditd sysstat`, or skip the preview and rely on your snapshot and console. The changed results of a real run and the verification are what count.

## 2. Apply

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml
```

When it ends, look at the `PLAY RECAP`: `failed=0` and `unreachable=0` is what you want. The play stops with an explicit message if the tunnel configuration is missing and `wireguard_bootstrap_peers` is empty, or if an entry in `secure_vps_services` is invalid. Fix the variable and run again; every task is safe to repeat.

If you run as a normal user rather than root, add `--ask-become-pass`; the playbooks use sudo.

## 3. Set the administrator password

The administrator account is created without a password, and sudo asks for one:

```bash
passwd admin
```

Choose a long passphrase. It is used for sudo and for the console, not for SSH (password login over SSH is off).

## 4. Run it again to prove idempotence

```bash
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml
```

The second run must report `changed=0`. Anything that changes again is a sign of drift or of a setting that is being overwritten by something else; investigate before you go on.

## 5. Prove the tunnel from your device

Do this **before** you close public SSH, from a second terminal on your own device:

1. Put the server's public key (`/etc/wireguard/wg0.pub` on the server) and its endpoint into the WireGuard tunnel on your device and activate it. See [Connect through the tunnel](../how-to/connect-through-the-tunnel.md) for the client configuration.
2. Check that a handshake happened:

   ```bash
   sudo wg show
   ```

   On the server, your peer should show a recent `latest handshake`.
3. Connect through the tunnel and use sudo:

   ```bash
   ssh admin@10.0.0.1
   sudo -v
   ```

If this does not work, do not close anything. Use [Connect through the tunnel](../how-to/connect-through-the-tunnel.md) to troubleshoot, or [Recover from a lockout](../how-to/recover-from-a-lockout.md).

## 6. Close public SSH

Only now, and only once step 5 worked, remove the rules that allow SSH from anywhere. List them with numbers:

```bash
sudo ufw status numbered
```

Delete each rule that allows port 22 (or the OpenSSH profile) **without** `on wg0` in it, highest number first, because numbers shift after every deletion. IPv4 and IPv6 are separate lines:

```bash
sudo ufw delete 3
```

Keep two rules: `51820/udp` (WireGuard) and `22/tcp on wg0` (SSH through the tunnel). If your provider has a network firewall, remove its public SSH rule too: close in the provider panel first, then in UFW (to open a port, do it the other way round).

If you used `accounts_key_from: ""` for the first run, set it back to your tunnel address now and run the baseline again.

Finally, confirm that port 22 from the public side is closed (from a machine outside the tunnel, a connection attempt should time out) and that your tunnel connection still works.

## What changed on the host

| Area | What the baseline did |
|---|---|
| Accounts | Created the login group, the `su` group, the administrator (sudo, SSH and `su` groups) and the `agent` account (SSH group only); wrote root-owned key files; installed `agent-access`. |
| SSH | Installed `/etc/ssh/sshd_config.d/00-hardening.conf` (key-only, group allow-list, no root login) and reloaded sshd. On cloud-init hosts, stopped cloud-init from re-enabling password login. |
| `su` | Limited `su` to members of the `su` group. |
| Kernel | Added `/etc/sysctl.d/60-hardening.conf`. |
| DNS | Only if enabled: strict DNS-over-TLS through systemd-resolved. |
| Auditing | Installed auditd with a focused rule set and log rotation limits. |
| fail2ban | Added the tunnel network to its ignore list (if fail2ban is installed). |
| WireGuard | Installed `wireguard-tools`, created `/etc/wireguard/wg0.conf` once, enabled `wg-quick@wg0`. |
| sysstat | One averaged sample per minute, 28 days kept. |
| Firewall | Default deny incoming, allow outgoing, WireGuard port open, SSH on the tunnel interface only, plus rules for your declared services. |

Every file, owner and mode is listed in [Commands and files](../reference/commands-and-files.md).

Next: [Verify and reboot](verify-and-reboot.md).
