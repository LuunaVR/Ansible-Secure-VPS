# 0001 Key-Only SSH

## Decision

SSH accepts public keys only. Root login, password login and keyboard-interactive login are off. Only members of one group may log in. The configuration is a drop-in named `00-hardening.conf`, and on hosts that use cloud-init a second file sets `ssh_pwauth: false`.

## Context

A fresh VPS image usually ships with root and password login enabled, and a brute-force attempt can arrive within minutes of the first boot. The provider's image may add its own sshd drop-in, and cloud-init may add another that re-enables passwords.

## Reasoning

- Key-only login removes password guessing as an attack.
- sshd keeps the first value it reads for each keyword and reads drop-ins in name order. Naming ours `00-` makes it win over the provider's and cloud-init's files, which sort later.
- cloud-init can rewrite SSH settings on later boots, so it is told not to.
- A group allow-list means a new account cannot log in until it is deliberately added.
- Limiting attempts (3) and the login grace time (30 seconds) costs nothing.
- Keys are kept in root-owned files (see [0003](0003-accounts-and-key-files.md)), so keys that a provider's panel pushes into a home directory do not matter. Such pushes have been seen to write a key and an end marker on one line without a newline, which sshd rejects; do not rely on them.
- The configuration is validated with `sshd -t` before the service is reloaded.

Verification: a key login works from a new connection, a password attempt is refused, and the server advertises only `publickey`. The `verify_baseline` playbook checks the effective values reported by `sshd -T` and asks the running sshd which login methods it offers.

## How to reverse

Remove `/etc/ssh/sshd_config.d/00-hardening.conf` and reload the SSH service. Remove `/etc/cloud/cloud.cfg.d/zz-hardening.cfg` if you also want cloud-init to manage SSH password login again. Do it from the console: without that file sshd no longer reads the keys in `/etc/ssh/authorized_keys/`, so logins with those keys stop working (see [Recover from a lockout](../how-to/recover-from-a-lockout.md)).
