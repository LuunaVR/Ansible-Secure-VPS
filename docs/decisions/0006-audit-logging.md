# 0006 Local Audit Logging

## Decision

Install `auditd` with a focused rule set and log locally only. No alert ever forwards raw command lines. Log files rotate at 50 MB with 8 files kept (at most 400 MB), both adjustable.

## Context

After an incident you need to know who changed what, and an operator needs evidence of what an automation account did. A full SIEM or network intrusion detection is out of proportion for one server.

## Reasoning

- A focused rule set stays readable. It records changes to identity and authentication files, sudo and PAM configuration, SSH configuration and key files, WireGuard and firewall configuration, fail2ban configuration, local admin tools, systemd units, cron, audit configuration, kernel module loads and time changes, plus every command run by a logged-in account. The original login stays attached when a command runs through sudo, so automation and administrator actions are distinguishable.
- The security watcher reads the audit log to report changes to watched files, but never forwards the command lines, because they can contain sensitive arguments.
- Rules are not locked, so they can change without a reboot while the setup evolves. Locking is a later hardening step; the trade-off is that a root attacker can also change them.
- Reading the log: `ausearch --input-logs -k <key> -i` and `aureport --input-logs -k --summary`. The `--input-logs` flag matters when the command's input is a pipe or an SSH script.
- Lesson: when rules are reloaded, old and new rule files must never coexist, or the loaded rule set becomes a mix of both and no longer matches what you intended. Replace a rule file rather than adding a second one beside it.
- Not included: network intrusion detection, a central log store and file integrity monitoring.

## How to reverse

Remove `/etc/audit/rules.d/60-secure-vps.rules`, reload the rules with `augenrules --load`, and stop and disable `auditd` if you do not want it at all. Note that the security watcher then no longer sees file-change events.
