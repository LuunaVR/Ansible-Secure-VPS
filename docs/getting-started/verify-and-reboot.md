# Verify and reboot

After the first run, prove that the host matches the baseline, reboot, and prove it again. A baseline that only holds until the next reboot is not a baseline.

## Run the verification

The verification is a playbook that copies one read-only script to the host, runs it as root and fails when a check fails. It changes nothing except placing the script and its settings.

```bash
sudo -i
```

In the root shell:

```bash
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.verify -e @host_vars.yml
```

Pass the same variables file you used for the baseline: it tells the checks your account names, tunnel subnet and which optional features (encrypted DNS, Netdata, monitoring) to expect.

The play prints only the failing checks, the checks that were skipped on purpose (`SKIP`) and a final line such as `RESULT: 60 passed, 0 failed, 2 skipped`. When a check fails, the play fails and the failed task shows the script output.

Expectations follow what you enabled: the `agent` account, the tunnel, encrypted DNS, Netdata and each monitoring component are only checked when they are on, services you declared in `secure_vps_services` are expected rather than reported, and Discord webhooks or a heartbeat URL you have not configured yet are skipped, not failed.

To see every `PASS` line and the details of a failure, run the script by hand. It uses the settings of the last `verify` run, so it checks the same things:

```bash
sudo bash /usr/local/lib/secure-vps/verify-baseline.sh
```

After you change your variables, run the `verify` playbook again so the script gets the new settings.

Save the output before and after a change and compare. The meaning of every check is in [Verification checks](../reference/verification-checks.md).

## Common failures on a first run

| Failing check | Usual cause |
|---|---|
| `access cutover confirmed` | You have not run `sudo secure-vps-access confirm` yet; see [First run](first-run.md), step 5. |
| `no SSH rollback pending` | A run changed the SSH hardening and you have not confirmed it yet, so it will revert by itself. Run `sudo secure-vps-access confirm` from a new session. |
| `running sshd offers only publickey` | sshd still runs with older settings than its files hold. Load them with `sudo systemctl reload ssh`. |
| `no unexpected public allow rules` | A firewall rule you or your provider's image created still allows a port from anywhere (for example an old `ufw allow 22/tcp`; a `ufw limit` rule counts too). Delete it, or declare the port in `secure_vps_services` if it is a service you run on purpose. |
| `no stale tunnel rules` | A rule on the tunnel interface for a port that nothing declares any more. The baseline removes its own obsolete rules; one you added yourself stays until you delete it. |
| `fail2ban active`, `chrony active`, `unattended-upgrades active` | The service stopped. With `base_packages_install: false` these checks are skipped. |
| `automatic updates switched on` | APT's own settings switch automatic updates off. The baseline switches them on; run it again, and look for a later file in `/etc/apt/apt.conf.d/` that switches them off. |
| `programs use the encrypted resolver` | `/etc/resolv.conf` names another resolver; see [Recover DNS](../how-to/recover-dns.md#diagnose). |
| `admin has a password for sudo` | The cutover has not been confirmed yet: `sudo secure-vps-access confirm` asks you to choose the administrator password. |
| `at least one peer` | The tunnel has no peers; see [Add or replace a WireGuard device](../how-to/add-or-replace-a-wireguard-device.md). |
| `agent key file present` | Only checked when `accounts_agent_enabled` is on: agent access is switched off, or `accounts_agent_pubkey` is empty. |
| Monitoring checks | You set `verify_baseline_expect_monitoring: true` before applying the monitoring playbook. |

`-e verify_baseline_fail_on_failure=false` only collects a report instead of failing the play. It is for a host you are still setting up; it is not a fix for a valid configuration, and a failure you silence this way is still a failure.

!!! note
    Services you declare in `secure_vps_services` are known to the verification: a `public` one is expected (its firewall rule and its listener are not reported), a `tunnel-only` one must stay on the tunnel. Anything else that is public is reported. See [Add a service](../how-to/add-a-service.md).

## Reboot and verify again

```bash
sudo reboot
```

Wait for the server, reconnect through the tunnel (it comes back by itself because `wg-quick@wg0` is enabled at boot), and run the verification again:

```bash
sudo -i
```

In the root shell:

```bash
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.verify -e @host_vars.yml
```

Both runs should pass. If the reboot breaks something, the check that fails tells you which layer did not come back on its own; fix it in the variables or the roles, never only by hand.

If you enabled the monitoring boot notice, the system channel shows **Server Started** and the uptime channel shows **Back Online** after the reboot (see [Notifications](../reference/notifications.md)).

Next: [Next steps](next-steps.md).
