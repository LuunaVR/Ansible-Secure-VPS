# Recover DNS

Encrypted DNS (`secure_vps_dns_dot_enabled: true`) is **strict**: systemd-resolved uses DNS-over-TLS with certificate name validation and DNSSEC, there is no plaintext fallback, and the global routing domain is `~.`. That is deliberate. The price is that an outage of the resolver providers, or a network that blocks outbound TCP 853, breaks name resolution instead of silently degrading to plaintext.

This page applies only if you enabled it.

## Recognise it

Names do not resolve, for example `resolvectl query example.com` fails or `apt` cannot find its mirrors, but connections to raw IP addresses work. The tunnel keeps working, because it uses addresses, not names. The console always works without DNS.

The baseline can also stop with **Encrypted DNS did not complete**. The message names the step that failed: the name lookup, or the check of `/etc/resolv.conf` (step 2 of [Diagnose](#diagnose)). A file that names another resolver already stops the run at its start, before anything is changed.

## Diagnose

Connect through the tunnel (or use the console) and work through these:

1. **What is resolved using?** The servers should be the encrypted ones, with DNS-over-TLS on:

    ```bash
    resolvectl status
    ```

2. **Do programs use it?** `/etc/resolv.conf` must name only the local resolver, `127.0.0.53` or `127.0.0.54`:

    ```bash
    grep ^nameserver /etc/resolv.conf
    ```

    If it names another address, programs skip encrypted DNS. The baseline then stops and rolls back a DNS change it made in that run, and the verification reports `programs use the encrypted resolver`. Neither changes the file. Usually it should be this link; set it and run the baseline again:

    ```bash
    sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    ```

3. **Is TCP 853 reachable?** The resolver addresses are in the managed drop-in. Test the first one:

    ```bash
    resolver=$(awk -F'[= #]' '/^DNS=/{print $2}' /etc/systemd/resolved.conf.d/10-secure-vps-dot.conf)
    timeout 5 bash -c "</dev/tcp/$resolver/853" && echo open
    ```

    If it does not print `open`, your network or provider blocks port 853, or the resolver is down.

4. **What does the resolver log say?**

    ```bash
    journalctl -u systemd-resolved --since -15min
    ```

5. **Is it one name or everything?** A DNSSEC validation failure affects only the one failing domain (that is DNSSEC working). If every name fails, look at the connection (step 3).

## Temporary relief

Relax the setting with a **separate** drop-in that sorts after the managed one, instead of editing the managed file. Later drop-ins win, and removing yours is the whole restore.

Pick one level, the mildest that works.

**Opportunistic DNS-over-TLS.** Still tries TLS but falls back to plaintext when it cannot connect:

```bash
sudo tee /etc/systemd/resolved.conf.d/90-temporary-relief.conf >/dev/null <<'EOF'
[Resolve]
DNSOverTLS=opportunistic
EOF
sudo systemctl restart systemd-resolved
```

**Plaintext, as a last resort.** No encryption and no DNSSEC; use only until the cause is fixed:

```bash
sudo tee /etc/systemd/resolved.conf.d/90-temporary-relief.conf >/dev/null <<'EOF'
[Resolve]
DNSOverTLS=no
DNSSEC=no
EOF
sudo systemctl restart systemd-resolved
```

If the configured resolvers themselves are unreachable, also point to one you trust. An empty `DNS=` first resets the list:

```ini
DNS=
DNS=<address of a resolver you trust>
```

Check:

```bash
resolvectl query example.com
```

!!! warning "Write down that you relaxed the setting, and when"
    A relaxed resolver is a weaker host, and the verification will report it (`DNS-over-TLS on`, `DNSSEC validation on`) until you restore.

## Restore strict mode

1. Remove the relief file and restart the resolver:

    ```bash
    sudo rm /etc/systemd/resolved.conf.d/90-temporary-relief.conf
    sudo systemctl restart systemd-resolved
    ```

2. If you changed the managed files by hand instead, run the baseline again. The `dns_dot` role puts them back, and the play reloads the network configuration and restarts the resolver:

    ```bash
    sudo -i
    ```

    In the root shell:

    ```bash
    cd /opt/secure-vps
    export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
    ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.baseline -e @host_vars.yml
    ```

3. Confirm with `resolvectl status` and run the [verification](../getting-started/verify-and-reboot.md).

## Turn encrypted DNS off for good

Set `secure_vps_dns_dot_enabled: false` and run the baseline. Note that the role stops managing the files rather than removing them: delete `/etc/systemd/resolved.conf.d/10-secure-vps-dot.conf` and the link drop-in under `/etc/systemd/network/10-netplan-eth0.network.d/` yourself (use your interface name), then restart `systemd-resolved` and run `networkctl reload`.

## Nothing helps

Use the provider console, which needs no DNS, and, as the last step, restore a snapshot. See [Recover from a lockout](recover-from-a-lockout.md).
