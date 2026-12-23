# 0011 Ansible Collection and Local Mode

## Decision

The baseline is an Ansible collection (`luunavr.secure_vps`) of small roles with four playbooks (`tunnel`, `baseline`, `monitoring`, `verify`), using built-in modules and ansible-core only. Everything environment-specific is a variable. The mode in regular use is local mode on the server itself: `ansible-playbook -i 'localhost,' -c local ...`.

## Context

A hardening baseline must be repeatable, reviewable and safe to re-run. Ansible does not run on Windows as a controller, and a freshly provisioned server may be reachable only through the tunnel that the baseline itself creates.

## Reasoning

- Small roles with one job each can be applied, tested and reverted independently. Bootstrap, baseline, monitoring, application and verification stay in separate roles and playbooks.
- Variables use two prefixes. Variables shared by several roles start with `secure_vps_`; the others start with the role name. Every variable is documented in the generated [variables reference](../reference/variables.md).
- The repository holds placeholders only. Real values live in untracked host variables and secret files.
- Local mode works from a Windows workstation: connect to the server over SSH and run Ansible there. It also needs no controller path into the server while the tunnel is being set up. Remote-controller mode from Linux, macOS or WSL is supported by the layout but untested.
- Proven by running for real, not only in check mode: repeated runs report no change, deliberate drift is corrected, and the verification runs before and after a reboot. On the disposable test server it passed 51 of 52 checks; the one failure was a firewall rule that the test itself had added and that the check is meant to flag.
- Hard-won lessons: extra variables override play variables, so a value passed with `-e` wins over everything else; check mode cannot preview units that do not exist yet, so a first check-mode run cannot show everything a real run will do; a rendered file with environment values must not be shown in a diff (those tasks disable diff); timers must be started, not only enabled; and old and new audit rule files must never coexist ([0006](0006-audit-logging.md)).
- The roles only write the files and settings they document, and the firewall role removes only rules it added itself: removing a service from your configuration removes its rule on the next run ([0014](0014-firewall-rule-ownership.md)).
- `wireguard_bootstrap` never rewrites an existing configuration, and `verify_baseline` is read-only, apart from placing its script.

## How to reverse

Remove the roles from your own playbook. The roles do not roll back their changes automatically; each change is a file or setting that can be reverted as described in the other decision records. Before a risky change, take a provider snapshot.
