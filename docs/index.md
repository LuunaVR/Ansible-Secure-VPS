# Ansible-Secure-VPS

`luunavr.secure_vps` is an Ansible collection that turns a fresh Ubuntu VPS into a locked-down, monitored server, without locking you out on the way. You run it on the server itself, and it leaves room for any workload on top.

<div class="diagram" markdown>
[![Your admin laptop connects through a WireGuard tunnel to key-only SSH on your server. On the server, the Secure VPS Baseline hardens SSH and installs the monitoring tools, which send alerts to your Discord channels.](assets/diagrams/readme-overview-light.png){ width="400" }](assets/diagrams/readme-overview-light.png){ .diagram-light }
[![](assets/diagrams/readme-overview-dark.png){ width="400" }](assets/diagrams/readme-overview-dark.png){ .diagram-dark aria-hidden="true" tabindex="-1" }
</div>

## Get started

You need a fresh Ubuntu 26.04 VPS with console access through your provider, and an SSH key. Then follow these steps in order:

1. [Prerequisites](getting-started/prerequisites.md): check what your server and computer need.
2. [Install the collection](getting-started/install-the-collection.md): pin a version and install it on the server.
3. [Configure your host](getting-started/configure.md): write one variables file.
4. [First run](getting-started/first-run.md): preview, apply, and confirm your new access.
5. [Verify and reboot](getting-started/verify-and-reboot.md): check the result, then see [Next steps](getting-started/next-steps.md).

!!! warning "Keep console access open"
    Keep your provider's console open during the first run. It is your way back in if a step goes wrong.

## What you get

- **A safe switch to the new access.** Your current way in stays open until you prove the new one works. If you don't confirm in time, the SSH changes roll back by themselves.
- **Private administration.** Key-only SSH, reachable through a private WireGuard tunnel.
- **A firewall that owns its rules.** It removes only the rules it added, and keeps and reports the rest.
- **Hardening.** Accounts, SSH, kernel settings, auditing, fail2ban and automatic security updates.
- **Monitoring.** Alerts for security events, boot and daily reports, an external heartbeat and optional Netdata.
- **Verification.** A read-only check that the server still matches your configuration.

## After setup

- [How-to guides](how-to/connect-through-the-tunnel.md): everyday tasks, such as connecting, adding a device or recovering from a lockout.
- [Reference](reference/variables.md): every setting, check and command.
- [Concepts](concepts/overview.md): how the baseline works and why.
- [Compatibility](reference/compatibility.md): what is supported and tested.

Report problems on the [issue tracker](https://github.com/LuunaVR/Ansible-Secure-VPS/issues).
