# Prerequisites

What you need before the first run. Check each item; a missing one is far cheaper to fix now than during a lockout.

## The server

- A fresh Ubuntu 26.04 VPS (the tested target). Other apt and systemd based distributions are untested.
- **Console access** from your provider (a web console or a text console) that works without SSH. This is your safety net.
- Root access for the first run, for example from the console or from the initial account your provider created.
- Outbound internet access from the server: apt repositories, the git repository of the collection, and, depending on what you enable, HTTPS to Discord and to your heartbeat service, the Netdata repository, and outbound TCP 853 for encrypted DNS.
- Enough hardware: 1 vCPU and 1 GB of memory is the smallest size tested; 2 vCPU and 2 GB is recommended. See [Hardware requirements](../concepts/hardware-requirements.md).
- A provider **snapshot** if your provider offers one. Take it before the first run; it is the quickest rollback.
- A public IPv4 address (documentation examples use `203.0.113.10`) and, if your provider has a network firewall in front of the server, the ability to allow UDP 51820 there for WireGuard.

### Packages the collection expects but does not install

The roles install `ufw`, `auditd`, `wireguard-tools` and `sysstat` themselves. The verification also expects these to be present and running, so make sure they are on the server (a stock Ubuntu Server image normally has the first two):

| Package or service | Why |
|---|---|
| OpenSSH server | The baseline hardens it. It may run socket-activated (`ssh.socket`) or as a plain `ssh.service`, depending on the image; the verification and the security watcher accept either. |
| `chrony` | Time synchronisation (checked by the verification). |
| `unattended-upgrades` | Automatic security updates (checked by the verification). |
| `fail2ban` | Banning. The collection adds the tunnel network to its ignore list and keeps the service enabled and running; it skips both when fail2ban is missing. |
| `git` | Needed to install the collection from a git commit. |

```bash
sudo apt-get update
sudo apt-get install -y fail2ban chrony unattended-upgrades git
```

### If your provider assigns the address by DHCP

Many VPS images configure the public address with DHCP, which leaves the DHCP client listening on `udp:68`. The verification and the security watcher treat any public listener other than SSH and WireGuard as unexpected, so declare it:

```yaml
secure_vps_extra_public_listeners: ["udp:68"]
```

Without it, the verification reports "only expected public listeners" and the watcher raises a critical "unexpected public listener" alert. Check what your host listens on with `ss -H -ltun` before the first run.

## The controller

In the tested setup the controller is the server itself (local mode), so you need Ansible on the server:

- `ansible-core` 2.20.7 or newer and Python 3. It was tested on a server with 2.20.1 and runs in CI with 2.20.12; the collection itself needs 2.20.0. Versions before 2.20.7 have a known flaw (CVE-2026-11332) in `ansible-galaxy role install`: this collection never installs roles, but never install a role you do not trust with those versions. Check yours with `ansible --version`.
- Use your distribution package if it is recent enough, otherwise install `ansible-core` with `pipx` or into a virtual environment.
- On Ubuntu or Debian, install it **without recommended packages**: `ansible-core` recommends the full community `ansible` bundle, which adds about 216 MB of installed files and many Python libraries that this collection never uses (every task uses `ansible.builtin` only). On a small server that matters.

```bash
sudo apt-get install -y --no-install-recommends ansible-core
```

```bash
ansible --version
```

> **Note:** Windows cannot be an Ansible controller. Running from a Linux or macOS machine over SSH (remote-controller mode) is supported by the layout but untested.

## Your own device

- A WireGuard client (the official app on Windows, macOS, Android and iOS, or `wireguard-tools` on Linux).
- An SSH client and an SSH key pair. Generate the key on your device; only the public half ever goes on the server.

```bash
ssh-keygen -t ed25519
```

- The ability to generate a WireGuard key pair on the device, so the private key never travels.

## Decisions to make first

- The **tunnel network**. The examples use `10.0.0.0/24`, the server on `10.0.0.1` and your first device on `10.0.0.2`.
- Whether to enable **encrypted DNS** (`secure_vps_dns_dot_enabled`). It is strict: with no plaintext fallback, a blocked TCP 853 breaks name resolution. Leave it off until you know outbound 853 works. See [Recover DNS](../how-to/recover-dns.md).
- Whether to enable **Netdata** (`secure_vps_netdata_enabled`) and which **monitoring components** you want.
- Where your **secrets** will live on the controller (webhook URLs, a heartbeat URL, preshared keys). Keep them in a root-only directory outside any repository.

Next: [Install the collection](install-the-collection.md).
