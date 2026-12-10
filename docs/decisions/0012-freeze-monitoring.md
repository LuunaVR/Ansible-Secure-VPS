# 0012 Filesystem Freeze Monitoring

## Decision

An optional component, `freeze`, passively monitors the periodic filesystem freezes that a hypervisor can request through a QEMU/KVM guest agent. It is off by default. The guest agent itself is left enabled.

## Context

Where the provider uses the guest agent for snapshots or backups, the filesystem is frozen and thawed regularly. On one measured setup this happened about every 5 minutes (with gaps up to 15), each freeze lasting about 150 to 300 ms (worst seen 1.2 s), with the write stall seen by applications about equal to the freeze. Short stalls are harmless for most workloads but are worth knowing about for latency-sensitive ones. Restricting the agent would gain little, because whoever controls the panel already has the console, rescue mode and snapshot restore, and it could break provider features.

## Reasoning

- `vpsmon-freeze` follows the guest agent's journal and pairs each freeze and thaw to get the duration. A gentle write probe (a small synced write every 25 ms, only for about 50 seconds around the next predicted freeze) measures the stall applications see. Rows go to a CSV file; the daily digest summarises them.
- It alerts only on abnormal behaviour: a freeze over 3 s (warning) or 10 s (critical), writes blocked for 10 s or 60 s, or the regular freezes stopping for 30 minutes.
- **A missing thaw message is not evidence of a freeze.** Journal delivery can be late by seconds. A freeze without a thaw is therefore believed only after two independent checks: a fresh read of the journal, and a real test write that must be blocked for 3 s. Durations always come from the agent's own event timestamps, never from arrival time. Deliveries of 2 s or more are recorded as journal delays and shown in the digest.
- The unit has a hard task limit, at most one write-test thread and one journal-read child at a time, and abandons a child that will not exit, so a genuine long freeze cannot accumulate blocked processes.
- Pitfalls found: the journal cannot persist the freeze line while the filesystem is frozen, so both lines reach a follower after the thaw (their timestamps are still correct); buffered line reading can hold a line back, so the watcher reads raw chunks; a probe that starts only after the freeze event measures nothing, so the window starts before the predicted freeze (the interval jitters by about 10 s either way).
- The probe costs a small amount of tiny rewrites per day. It is not continuous benchmarking.

## How to reverse

Remove `freeze` from `monitoring_agent_components` and run the role, or run `systemctl disable --now vpsmon-freeze`.
