# Verify and reboot

After the first run, prove that the host matches the baseline, reboot, and prove it again. A baseline that only holds until the next reboot is not a baseline.

## Run the verification

The verification is a playbook that copies one read-only script to the host, runs it as root and fails when a check fails. It changes nothing except placing the script.

```bash
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.verify -e @host_vars.yml
```

Pass the same variables file you used for the baseline: it tells the checks your account names, tunnel subnet and which optional features (encrypted DNS, Netdata, monitoring) to expect.

The play prints only the failing checks and a final line such as `RESULT: N passed, 0 failed`. When a check fails, the play fails and the failed task shows the script output.

To see every `PASS` line, run the script by hand with the same values as environment variables. The defaults are the generic ones (`admin`, `agent`, tunnel prefix `10.0.0.`):

```bash
sudo env VERIFY_TUNNEL_PREFIX=10.0.0. bash /usr/local/lib/secure-vps/verify-baseline.sh
```

Save the output before and after a change and compare. The meaning of every check is in [Verification checks](../reference/verification-checks.md).

## Common failures on a first run

| Failing check | Usual cause |
|---|---|
| `no public allow rules except WireGuard` | A public SSH rule still exists; delete it (see [First run](first-run.md), step 6). |
| `fail2ban active`, `chrony active`, `unattended-upgrades active` | The package is not installed or not running; see [Prerequisites](prerequisites.md). |
| `at least one peer` | The tunnel has no peers; see [Add or replace a WireGuard device](../how-to/add-or-replace-a-wireguard-device.md). |
| `agent key file present` | Agent access is switched off, or `accounts_agent_pubkey` is empty. |
| Monitoring checks | You set `verify_baseline_expect_monitoring: true` before applying the monitoring playbook. |

To only report failures without failing the play, add `-e verify_baseline_fail_on_failure=false`.

> **Note:** The verification knows about the baseline: SSH and WireGuard as the only public listeners. A service you declare as public in `secure_vps_services` is reported by two checks (`no public allow rules except WireGuard` and `only expected public listeners`). That is expected; make sure the only failures are the ports you declared on purpose. See [Add a service](../how-to/add-a-service.md).

## Reboot and verify again

```bash
sudo reboot
```

Wait for the server, reconnect through the tunnel (it comes back by itself because `wg-quick@wg0` is enabled at boot), and run the verification again:

```bash
sudo -i
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.verify -e @host_vars.yml
```

Both runs should pass. If the reboot breaks something, the check that fails tells you which layer did not come back on its own; fix it in the variables or the roles, never only by hand.

If you enabled the monitoring boot notice, the system channel shows **Server Started** and the uptime channel shows **Back Online** after the reboot (see [Notifications](../reference/notifications.md)).

Next: [Next steps](next-steps.md).
