# 0007 Notification Pipeline

## Decision

A small monitoring agent, written in Python with the standard library only, sends Discord embeds to up to four channels: uptime, system, security and digest. The channels are fed by systemd services and timers installed by the `monitoring_agent` role.

## Context

One server, one owner. Alerts must be few, readable and trustworthy, because a noisy channel gets muted and then fails silently.

## Reasoning

- **One embed per event**, colour showing severity (purple test, blue information, green recovery, amber warning, red critical), short Title Case titles and field names, and a stable key per alert.
- **Privacy of the messages.** No footer, no host name, no address and no identifier are sent. Times are Discord timestamps, shown in each viewer's own time zone. The webhook's own name and avatar are used.
- **Noise control.** One-off events have a per-key cooldown and repeats are counted. Stateful problems are sent once, again only on a severity change or after a long reminder interval, and a recovery message with the duration follows. State is kept in a locked file.
- **Content.** Security change messages list files as created, modified or deleted and hide tool working files. The daily digest is a compact set of facts with a short Needs Attention list, and flags only meaningful findings. A stale tunnel handshake is never a finding by itself.
- **Secrets.** Webhook URLs are read from a root-only file and are never put on a command line, because auditd records arguments. Sending uses the Python standard library.
- **Privileges.** Netdata's alarm sender runs as an unprivileged user and reaches the notifier through one narrow sudo rule.
- **Safe to deploy.** The tools are covered by unit tests; a broken file once caused a crash loop, so check the tests before deploying changes to them. Services are resource-limited and run with a restricted environment.
- Lesson: timers must be started, not only enabled, or the first run waits until the next boot.
- **Not covered.** If the whole server is down, nothing on it can send anything. That is what the external heartbeat is for ([0008](0008-external-heartbeat.md)).

## How to reverse

Set `monitoring_agent_components` to an empty list and run the role, or run `systemctl disable --now` on the `vpsmon-*` units, and delete `/etc/vpsmon`, `/var/lib/vpsmon`, `/var/log/vpsmon`, `/usr/local/lib/vpsmon` and the `vpsmon-*` commands in `/usr/local/sbin`.
