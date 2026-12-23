# Tune for a small server

Make the monitoring lighter on a server with 1 GB of memory and one CPU, without turning any security control off. The baseline itself (firewall, SSH, audit, WireGuard, fail2ban) is already small. The tunable cost is Netdata. Background and numbers are in [Hardware requirements](../concepts/hardware-requirements.md).

## What you can change

All of these are variables of the `monitoring_netdata` role. Defaults keep the original behaviour.

| Variable | Default | Small server | Effect |
|---|---|---|---|
| `monitoring_netdata_update_every` | `1` | `2` | Seconds between samples. The biggest CPU lever: sampling every 2 seconds roughly halves the per-sample work. |
| `monitoring_netdata_tier0_retention_size` | `1GiB` | `256MiB` | Disk for the finest tier. Mainly a disk setting. The daemon's anonymous memory was lower in the small-server run, but which of the changed settings caused it was not isolated. |
| `monitoring_netdata_memory_high` | `300M` | `150M` | systemd reclaim threshold for the service. |
| `monitoring_netdata_memory_max` | `512M` | `250M` | Hard ceiling for the service. |
| `monitoring_netdata_go_d_modules` | `[wireguard, ping, systemdunits]` | `[wireguard]` | Which Go collectors run. Saves only a few MB per module. |
| `monitoring_netdata_cpu_quota` | `25%` | unchanged | CPU cap for the service. |

Example in your host variables:

```yaml
monitoring_netdata_update_every: 2
monitoring_netdata_tier0_retention_size: 256MiB
monitoring_netdata_memory_high: 150M
monitoring_netdata_memory_max: 250M
monitoring_netdata_go_d_modules: [wireguard]
```

Apply with the monitoring playbook, then run the verification:

```bash
sudo -i
```

In the root shell:

```bash
cd /opt/secure-vps
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections"
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.monitoring -e @host_vars.yml
ansible-playbook -i 'localhost,' -c local luunavr.secure_vps.verify -e @host_vars.yml
```

## What it bought (one test, one machine)

Measured on a 1 vCPU, 950 MB server, 120 seconds per sample, after the service had run for a few minutes. The CPU, write and available-memory rows come from one pair of runs made before the script-runner plugin was switched off; the anonymous-memory row comes from a second pair of runs with it off in both:

| | Defaults | Small-server values |
|---|---|---|
| CPU busy (average) | 8.5 % | 4.9 % |
| Disk writes (average) | 42 KB/s | 26 KB/s |
| Anonymous memory of Netdata (not reclaimable) | about 90 MB | about 69 MB |
| Memory available (average) | about 600 MB | about 620 MB |

Treat these as an indication, not a guarantee. It is one short run of each, on a shared machine, and PSS readings moved by 25 MB or more between runs of the same settings, so the memory gain in particular is small and uncertain. The CPU and write reductions were the clear effects. Resolution is lower: with `update_every: 2` the dashboard shows one point per 2 seconds, and alarms evaluate on that rhythm.

The memory ceilings (`150M` high, `250M` max) held without out-of-memory kills during the test, but the test was short. If Netdata is killed or restarts repeatedly (`systemctl status netdata`, `journalctl -u netdata`), raise `monitoring_netdata_memory_max` first.

## What the collection already does for you

- Machine-learning anomaly detection is off.
- Unused plugins are disabled, including the script-runner plugin (about 18 MB of PSS, 6 MB of it anonymous, on the test machine).
- Retention is bounded in time and size.

## What is up to you

These are image defaults on a stock Ubuntu server, not part of this collection. The collection does not change them. Removing them is your call, and the effect on your provider's tooling is not tested here: `snapd`, `fwupd`, `packagekit`, `ModemManager`, `udisks2`, `multipathd`, `upower`, `networkd-dispatcher`. Together they used roughly 100 MB of PSS on the test image.

Clear the package cache after provisioning (`sudo apt-get clean`); it grew by about 220 MB during the test.

## Measuring on your own server

Judge memory by `MemAvailable` (`grep MemAvailable /proc/meminfo`), not by "used" or "free", because the page cache is reclaimable. For one service, sum `Pss` from `/proc/<pid>/smaps_rollup` over the service's processes (`systemctl status` lists them). Compare before and after the same way, over at least a couple of minutes, and check `/proc/pressure/memory` for sustained pressure and `vmstat 5` for steady swapping. Do not read much into a single sample.

## If you should not shrink it

If the server has 2 GB or more and a spare CPU, the defaults are fine and give one-second resolution. Do not lower the memory ceilings below what you measured the service needing.
