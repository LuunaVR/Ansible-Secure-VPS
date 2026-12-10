# 0005 Restrict su to a Group

## Decision

Only members of one group (default `su-allowed`) may use `su` to become root. Only the administrator account is a member. The restriction is a line in `/etc/pam.d/su`: `auth required pam_wheel.so use_uid group=<group>`, placed after the line that lets root through.

## Context

Without it, any account that knows the root password can use `su`, including the automation account and any account an attacker compromises. Root's password is meant to be a console emergency credential, not an everyday one.

## Reasoning

- It costs one line and removes a path to root that has no audit advantage over sudo.
- Root itself, sudo and console login are unaffected (console login does not use `su`), so recovery still works.
- The automation account is deliberately not in the group; its privilege, if any, comes from its sudo rule, which the kill switch can remove.
- Behaviour was tested both ways: the automation account is refused by the group check, and the administrator passes the check and fails only at the password prompt when none is supplied.
- The baseline does not manage the root password. Make sure you have a working console login (see [Access Model](../concepts/access-model.md)).

## How to reverse

Remove the `pam_wheel` line from `/etc/pam.d/su`. The group can stay.
