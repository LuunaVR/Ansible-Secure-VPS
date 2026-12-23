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

### Packages: what you install and what the collection installs

You only need `git` (to fetch the collection) and Ansible itself (see below) before the first run. The collection installs and starts the rest:

| Package or service | Who installs it | Why |
|---|---|---|
| OpenSSH server | Already on the image | The baseline hardens it. It may run socket-activated (`ssh.socket`) or as a plain `ssh.service`, depending on the image; the verification and the security watcher accept either. It must listen on port 22 and on no other port; the run checks this first and stops if it does not. |
| `ufw`, `auditd`, `wireguard-tools`, `sysstat` | The collection | Firewall, audit logging, the tunnel, resource history. |
| `fail2ban`, `chrony`, `unattended-upgrades` | The collection (`base_packages` role) | Banning, time synchronisation, automatic security updates. Set `base_packages_install: false` only if you provide the same protections another way; the verification then skips the checks for them. |
| `git` | You | Needed to install the collection from a git commit. |

```bash
sudo apt-get update
sudo apt-get install -y git
```

### If your provider assigns the address by DHCP

Many VPS images configure the public address with DHCP, which leaves the DHCP client listening on `udp:68`. Nothing needs to be declared for it: the verification and the security watcher expect `udp:68` when, and only when, the system's own DHCP client holds it (`systemd-networkd`, `dhclient`, `dhcpcd` or NetworkManager). Anything else listening there is still reported.

If your provider's network firewall is stateful (most are), the DHCP replies to the server's own requests pass without a rule of their own. To be sure before you reboot, attach the firewall, then renew the address on the server with `sudo networkctl renew <interface>`: `ls -l --time-style=full-iso /run/systemd/netif/leases/` should show the lease file rewritten at that moment.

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

!!! note "Remote-controller mode"
    Windows cannot be an Ansible controller. Running from a Linux or macOS machine over SSH (remote-controller mode) is supported by the layout but untested. It needs an account on the server that already works before the first run: `root`, or the account your provider created, with an SSH key and the right to use sudo. Put its name in `ansible_user` (see the example inventory). After the baseline, only the administrator account you configured can log in, and its key may be restricted to your tunnel address, so from then on the controller has to be reachable through the tunnel, `ansible_user` must be the administrator, and you pass its sudo password with `--ask-become-pass`.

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
- Whether to enable **Netdata** (`secure_vps_netdata_enabled`) and which **monitoring components** you want. Discord notifications and the heartbeat are optional too: leave their files out and add them later; nothing fails or warns repeatedly in the meantime.
- Whether you want the dedicated **automation (`agent`) account** (`accounts_agent_enabled`). It is off by default and creates nothing when off.
- Whether to use the private **WireGuard** tunnel (the default). Without it (`secure_vps_wireguard_manage: false`), SSH stays reachable from the internet with key-only login, a rate-limiting firewall rule and fail2ban.
- Where your **secrets** will live on the controller (webhook URLs, a heartbeat URL, preshared keys). Keep them in a root-only directory outside any repository.

Next: [Install the collection](install-the-collection.md).
