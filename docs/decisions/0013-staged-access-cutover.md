# 0013 Staged Access Cutover with Rollback

## Decision

The baseline never closes the way you are using to reach the server until you have proven the new one, and it can put back the previous SSH configuration if you never do.

- **Inputs are checked first.** A `preflight` role makes no change and stops, naming the variable but never printing its value, when an input could lock you out or produce a wrong configuration (no administrator key, an invalid key, an unusable tunnel network or peer, sshd not on port 22).
- **The new path is added before the old one is closed.** While the cutover is unconfirmed, and if SSH was reachable from the internet before, the firewall keeps one temporary public SSH rule (`secure-vps: transitional ssh`) and the key source restriction (`from=`) is not applied.
- **You confirm from a new session.** `sudo secure-vps-access confirm` runs only as the administrator, through sudo, in a terminal session that came in through the tunnel network (or, without a tunnel, from any address) and from an address the key restriction allows. Then it removes the temporary rule, applies the restriction and records the confirmation. It refuses when the SSH hardening is not in place, for example because the time ran out.
- **The administrator password is chosen at the confirmation.** The administrator is created without a password. Until the cutover is confirmed, a narrow sudo rule (`/etc/sudoers.d/secure-vps-bootstrap`) lets it run only `secure-vps-access confirm` and `status` without one; `confirm` asks for the password in the same session, before it changes anything, and then removes the rule. Nothing has to be prepared on the administrator's device, and no root session has to be kept open.
- **A changed SSH hardening reverts by itself.** Before the SSH drop-in changes, the previous one is recorded; a run that changes nothing leaves that record alone. If the drop-in changed and no confirmation arrives within the window (`access_cutover_confirm_minutes`, 10 by default), the previous SSH configuration is restored. This is also true on a host that was confirmed before: the run says so, and the verification fails while the confirmation is pending.
- **A rollback that cannot be armed is not claimed.** If the rollback timer cannot be started, the previous SSH configuration is restored at once and the run stops with an error, instead of leaving a hardening in place that nothing will revert. Fix the cause (systemd) and run the baseline again.
- **The rollback never touches the firewall.** It restores the SSH configuration only, so it cannot reopen public SSH. If public SSH was already closed before the run, the run does not open it.
- A confirmation is valid for one access mode (tunnel or public). Switching between them needs a new check. A host that already completed a cutover with this collection is recognised and treated as confirmed, but never while a rollback is still armed: a host that is waiting for its confirmation stays unconfirmed, however often the baseline runs inside the window.

## Context

The first run changes how you log in. The documented safe order relied on the person typing the right commands in the right order; an empty administrator key, a mistyped peer or an unproven tunnel could still close the only working path. Closing the old path should be the last step, taken only after the new one has demonstrably worked, and a failure should leave you where you started.

## Reasoning

- Failures are cheapest to prevent before the first change, so the checks come first and name the variable.
- Keeping the existing way in until the new one is proven turns a mistake into a delay, not a lockout. The temporary rule is marked as the collection's own, so it can be removed exactly, and nothing else.
- Proving the new path from the server itself (the session's origin, sudo working, the key restriction allowing it) is more reliable than asking whether it worked.
- The automatic rollback covers the case where you walk away or cannot confirm. Restricting it to the SSH configuration, and leaving the firewall alone, avoids the opposite risk: a rollback that quietly exposes SSH to the internet.
- It is a lever for the person at the console, not a security boundary: anyone with root can change any of it.

## Limits

- The cutover has been run on real Ubuntu 26.04 servers at two providers, not on other distributions.
- A rollback restores the earlier SSH configuration, which on a fresh image may allow password or root login again. Use it to get back in, fix the cause, and run the baseline again.
- The timer is designed to keep running across a reboot during the window (it is enabled while a rollback is armed); that has not been exercised on a real host.

## How to reverse

Run `sudo secure-vps-access rollback` to restore the previous SSH configuration at once (it refuses, and changes nothing, when there is nothing to go back to). Remove the `access_cutover` role from the playbook to run without the staged behaviour; then the SSH hardening, the key restriction and the firewall are applied in one run, as before, and a mistake is on you and your console.
