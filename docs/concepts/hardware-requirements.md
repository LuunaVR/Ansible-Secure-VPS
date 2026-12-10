# Hardware requirements

What a server needs to run the baseline and the monitoring, and what each component costs. The numbers come from measurements on one small cloud server, and the limits of that evidence are stated with them. Where a figure is an estimate rather than a measurement, the text says so.

## Short version

| | Minimum (tested to work) | Recommended |
|---|---|---|
| CPU | 1 vCPU (shared) | 2 vCPU |
| Memory | 1 GB (about 950 MB usable) | 2 GB |
| Disk | 10 GB (estimate, see below) | 20 GB or more |
| Swap | Present (the test server had some; see below) | Present |

- **Tested to work** means the full baseline and monitoring ran, verified and stable, on 1 vCPU and 950 MB of usable memory, with no out-of-memory kills.
- **The disk figure is an estimate.** The test disk was 23 GB with about 7 GB in use after provisioning (including about 330 MB of package cache that `apt-get clean` removes); no 10 GB disk was tried. Netdata alone can grow to about 2 GB at its default retention.
- **Below 1 GB is untested.** The security components themselves are small (see the table below), but provisioning needed about 500 MB at its peak, so less memory needs swap and has not been tried.
- **Recommended** leaves room for the workload you actually run. The stack itself is light; the headroom is for what you add.
- Netdata is the largest single cost: most of the added memory and almost all of the added CPU (see [Per-component cost](#per-component-cost)). The [small-server how-to](../how-to/tune-for-a-small-server.md) shows how to shrink it without turning any security feature off.

## What was measured

| Item | Value |
|---|---|
| Machine | Shared-CPU cloud VPS, 1 vCPU, 950 MB usable memory, about 23 GB disk, about 2.4 GB swap, IPv4 only |
| System | Ubuntu 26.04.1, kernel and packages as shipped by the provider image, brought up to date |
| Stack | The baseline playbook and the monitoring playbook with their default values, then variants named below |
| Duration | Steady-state samples of 120 to 150 seconds, taken after the machine had been up for several minutes; provisioning measured over the whole run |
| Method | Memory by `MemAvailable` and by PSS (proportional set size, so shared pages count once), CPU, steal and I/O wait from `/proc/stat`, pressure from PSI, per-process figures from `smaps_rollup`. The page cache is **not** counted as used memory: it is reclaimable. |

Limits of this evidence:

- One machine, one provider, one short window per measurement. Shared-CPU machines vary with their neighbours, and the figures below will move a little between runs. Differences smaller than about 25 MB of PSS or a couple of CPU percentage points are within that noise.
- Nothing else was running. A real workload adds to every number here.
- IPv6 was not available on the test machine, so nothing here says anything about dual-stack overhead.

## Steady state

Before and after, same machine, default values:

| Metric | Stock image | With baseline and monitoring |
|---|---|---|
| Memory available (average) | 760 MB | about 600 MB |
| Memory in use (total minus available) | 188 MB | about 345 MB |
| Anonymous memory (not reclaimable) | 74 MB | about 215 MB |
| CPU busy (average / peak) | 1.3 % / 15 % | about 8 % / 31 % |
| CPU steal (average) | 0.04 % | 0.3 to 0.5 % |
| Disk writes (average) | 14 KB/s | about 30 to 40 KB/s |
| Swap in use | 0 | 8 to 42 MB (idle pages moved out; no sustained swapping) |
| Memory pressure (PSI) | 0 | 0 |
| Out-of-memory kills | 0 | 0 |

The added cost is therefore about 160 MB of memory and about 7 percentage points of one CPU, with the CPU cost almost entirely Netdata sampling every second.

A small representative workload (hashing, a loopback HTTP server and `fsync` writes) was run before and after. The two runs did not agree in a way that can be blamed on the stack: the "after" run was slower on the CPU test and faster on the HTTP test. That is the noise of a shared machine, so **no workload overhead figure is claimed**.

## Per-component cost

Memory is PSS per service. Netdata also shows its anonymous (not reclaimable) part, because most of its PSS is the program file itself, which the kernel can drop.

| Component | PSS | Notes |
|---|---|---|
| Netdata (all its processes) | 145 to 185 MB | About 90 MB of it is anonymous memory; the rest is file-backed. The Go collector process is the largest part. About 7 % of one CPU at one-second sampling (`apps.plugin` about 3 %, the daemon about 2.6 %, the Go collector about 1.4 %, read from a short 8-second window, so indicative only). |
| Security watcher (`vpsmon-security`) | about 17 MB | About 0.2 % CPU. The daily digest, heartbeat and boot notice are short-lived timers and add no steady memory. |
| fail2ban | about 17 MB | About 0.1 % CPU. |
| auditd | under 1 MB in user space | The kernel keeps its own audit buffers, which PSS does not show. Audit logs were 18 MB after the test period. |
| chrony | about 3 MB | |
| UFW and WireGuard | none in user space | They live in the kernel; the encryption worker showed negligible CPU on an idle tunnel. |

Netdata's disk use starts near zero and grows to its retention limits. With the default retention that is up to about 1 GiB for the per-second tier, plus the coarser tiers, so budget about 2 GB of disk for it.

Things on a stock image that cost memory but are not part of this collection (not changed by it, and not tested for removal): `snapd`, `fwupd`, `packagekit`, `ModemManager`, `udisks2`, `multipathd`, `upower` and `networkd-dispatcher` together used roughly 100 MB of PSS on the test image. Whether to remove any of them is your decision.

## Provisioning and re-running

These are short-lived peaks, not steady state. On 1 vCPU the CPU is saturated while Ansible runs.

| Step | Duration | Peak effect |
|---|---|---|
| Baseline, first run | about 95 s | CPU about 95 %; lowest available memory 540 MB |
| Baseline, re-run with nothing to change | 55 to 70 s | CPU about 90 %; Ansible itself is the cost |
| Monitoring agent | about 55 s | CPU about 95 % |
| Netdata installation | about 190 s | CPU about 87 %, a 44 MB package download, disk writes up to 100 MB/s, lowest available memory 450 MB, 41 MB of swap, memory pressure 5 % |
| Verification | under 10 s | |

Provisioning is where a small server is closest to its limit: about half the memory was in use at the peak. Do it before the server has a workload, or in a quiet window.

Installing development tools (ansible-lint in a virtual environment) took about 12 s and a 32 s lint run on the same machine, with no memory problem. Keep such tools off production servers regardless; this was a disposable machine.

## Other findings from the same tests

- **Reboot.** After a reboot the whole stack came back on its own: firewall, SSH settings, audit rules, WireGuard (a tunnel handshake and ping worked afterwards), Netdata, the watcher and the timers. The notice units are ordered after the network is online. The first boot-time deliveries failed only because the test's own receiver name had been wiped by the provider's boot-time host-file rewrite, which is an artifact of the test; the failures were logged, and re-running the units delivered the boot notice and the heartbeat. A reboot against a real endpoint was therefore not demonstrated end to end.
- **Re-applying repairs drift.** A runtime kernel value changed by hand, an SSH setting, a file mode, a disabled firewall and a stopped fail2ban were all corrected by one run of the baseline. Extra firewall rules are not removed.
- **A removed SSH hardening file is not a rollback.** The file also tells `sshd` where the key files are, so deleting it locks key users out until the baseline is applied again from the console. See [Recover From a Lockout](../how-to/recover-from-a-lockout.md).

## Not tested

- Less than 950 MB of memory.
- More than one vCPU, and dedicated-CPU machines. The advice for them is an estimate.
- IPv6.
- Encrypted DNS under load.
- Behaviour over weeks: log and Netdata database growth was measured over hours only.
