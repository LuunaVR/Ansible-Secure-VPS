# Testing

The collection is tested at four levels. The first two run on every push in CI; the last two need a real or virtual machine and are run by hand before a release.

| Level | What it proves | Where it runs |
|---|---|---|
| Static and unit tests | Variable specifications match defaults, the reference is not stale, the examples use documented variables, the roles' own conditions and templates behave as specified (see below), the notification agent logic and the repository tooling behave as specified, the documentation site tools catch what they exist for | CI and any machine with Python |
| Syntax and lint | Playbooks and roles parse, shell scripts and workflows are clean, YAML is well formed | CI |
| Convergence | The playbooks apply, a second run changes nothing, and the verifier passes | The converge workflow (pull requests, weekly, on demand) or a disposable host or container |
| VM-level tests | The behaviours that only a real machine shows: SSH settings, the firewall, WireGuard, systemd units and persistence across a reboot | A disposable virtual machine |

## Static and unit tests

```sh
python3 -I -m unittest discover -s tests/collection -p "test_*.py"  # the collection
python3 -I -m unittest discover -s tests/monitoring -p "test_*.py"  # the monitoring agent
python3 -I -m unittest discover -s tests/docs -p "test_*.py"        # the documentation site tools
python3 -I -m unittest discover -s scripts/tests -p "test_*.py"    # repository tooling and enforcement
python3 tools/generate_reference.py --check                        # the generated reference matches the role definitions
```

### Behaviour tests that do not need a server

The roles cannot be run under Ansible on every machine, so the decisions that keep an administrator from being locked out are tested by evaluating the roles' **own** expressions and templates, not copies of them:

- **Preflight** (`tests/collection/test_safety_rules.py`): every assertion of the `preflight` role is evaluated with Ansible-style filters against valid and invalid tunnel networks, peers, ports, names, key restrictions and interfaces.
- **Administrator key**: the expression that chooses the key that will be in place, with a supplied key, an empty value on a fresh host (refused), an existing managed key, and a damaged one (refused); the key file content with and without the confirmation.
- **Agent account**: nothing agent-specific may be created unless `accounts_agent_enabled` is on; turning it off revokes access and deletes nothing.
- **Firewall ownership**: every rule carries the `secure-vps:` comment; which rules are wanted for the tunnel, no-tunnel and declared-service cases; which existing rules are obsolete (only managed ones, only unwanted ones); the delete command; the order add, remove, enable.
- **Access tool** (`tests/collection/test_access_cutover.py`): the `secure-vps-access` template is rendered and run with bash against fake `ufw`, `who`, `systemctl` and `sshd` commands (the sudo environment is simulated). Rollback restores the previous drop-in (or removes it when there was none), never touches the firewall, and the timer acts only after the deadline. `confirm` refuses a session that is not through the tunnel, an address the key restriction would lock out, a missing sudo or terminal, and changes nothing when it refuses; it applies the restriction, removes only the temporary rule (highest number first) and cancels the rollback when it succeeds.
- **Verification** (`tests/collection/test_verifier.py`): the real script's exposure and stale-rule logic is cut out of the script and run against firewall status text: a declared public service is expected, a declared tunnel-only one does not excuse a public rule, stale tunnel rules are found.
- **Monitoring** (`tests/monitoring`): the rendered `security.json`, an unconfigured Discord channel (quiet, no crash, nothing recorded as announced), the health check (independent of the security watcher and the heartbeat), and the Netdata command (system channel only, Netdata keys only, cleaned texts, every misuse refused).
- **Documentation tools** (`tests/docs`): the rendered-site checker against synthetic pages, including the exact failure that broke the code blocks, and the safe unpacking of the site archive.

These tests use bash from Git on Windows; they skip when no bash exists. They prove the logic, not the behaviour of the real `ufw`, `sshd` or `systemd`.

## Clean-install test

A consumer installs the collection from a build, not from the working tree. The CI job creates a fresh virtual environment with the pinned `ansible-core`, builds the collection with `ansible-galaxy collection build`, installs the tarball into an empty collections path, and runs `--syntax-check` on the shipped playbooks using their fully qualified names. This proves that every file a consumer needs is inside the build and that nothing depends on the repository layout.

## Convergence

On a disposable host, with variables from `examples/host_vars.yml` adjusted for the machine:

1. Preview with `--check`.
2. Apply `baseline`, then `monitoring`.
3. Apply both again and confirm `changed=0`.
4. Confirm the access cutover from a second session through the tunnel, then run `baseline` once more and confirm `changed=0`.
5. Run `verify`.

The `converge` workflow does this on a GitHub-hosted runner for every pull request that touches the roles, the playbooks or the test itself (and weekly, and on demand). It runs `tests/e2e/run.sh`, which applies the shipped `baseline` playbook to the runner and checks: the first run, a second run that changes nothing, key login and refused password login, the staged access cutover and its automatic rollback by the real systemd timer, the confirmation from a session that comes through the tunnel network (and its refusal from anywhere else), the key restriction after the confirmation, and the firewall rules. A runner is a fresh, disposable Ubuntu machine, so it is a close stand-in for a new server, but it is not a provider's server: there is no provider console or firewall, and the runner's kernel decides whether the WireGuard, audit and sysctl parts can really run.

The same script runs in a disposable container with systemd (it refuses to run on any machine that is not a CI runner or a container, because it hardens the machine it runs on). A container has no audit support, so a local run leaves out the `auditd` role; CI does not.

## VM-level tests

`tests/vm/run-vm-test.sh` runs on a throwaway virtual machine (for example on a local hypervisor, never on a server you care about) as root. It has three steps, in this order, starting from a fresh snapshot:

1. `apply VARS_FILE` applies the baseline and monitoring, applies them again (nothing may change) and checks that the access cutover is still **pending** with its automatic rollback **armed**, also after the second run.
2. `rollback VARS_FILE` (optional, before confirming) lets the confirmation deadline pass, runs the rollback unit and checks the result, then applies the baseline again and checks that the cutover arms again. Restore the snapshot afterwards, or go on to step 3.
3. Confirm from a **new** SSH session as the administrator (`sudo secure-vps-access confirm`), then run `check`. Reboot and run `check` again.

What it checks, independently of the verifier:

- Cutover: while pending, the rollback is armed and its timer is running; after a rollback the previous SSH configuration is back, `sshd -t` accepts it, the firewall was not touched and the timer is stopped; after confirmation the temporary public SSH rule is gone and no rollback is armed.
- SSH: `sshd -T` reports key-only login, no root login and the expected group; the hardening drop-in sorts first.
- Firewall: UFW is active with default deny, the tunnel port is allowed, SSH is allowed on the tunnel interface only, and unrelated rules are untouched.
- WireGuard: the interface is up, listens on the configured port and its configuration is private.
- systemd: the monitoring units and timers are enabled and active, and no unit is in a failed state.
- Persistence: all of the above still holds after a reboot.

Not covered by the script, and still to be checked by hand on the VM: a rollback timer that cannot be started, and the encrypted-DNS rollback.

Keep the hypervisor console open while it runs. The test changes how the machine accepts logins.

## Verification status

This is what has actually been done. Nothing outstanding is implied to be verified.

| Area | Implemented | Tested locally (Windows) | Independently verified (Linux) | Not yet run |
|---|---|---|---|---|
| Core roles and playbooks (as of the first server test) | yes | static checks, collection tests | provisioned a fresh Ubuntu 26.04.1 server (1 vCPU, 950 MB) through the real collection workflow: baseline and monitoring applied, the verifier passes (51 of 52; the one failure is the test's own firewall rule), re-runs change nothing, a hand-made drift, a disabled firewall, a removed SSH hardening file and a stopped fail2ban are all corrected by one run, the stack survives a reboot, key-only SSH and the group restrictions behave as documented, the WireGuard tunnel completes a handshake and carries traffic (also after a reboot), the agent kill switch works, and the firewall closes the public ports as expected (checked from outside) | a VM-level test on a local hypervisor, IPv6, encrypted DNS, weeks of runtime, and a reboot against a real notification endpoint (the test receiver's name was lost at boot, so boot-time delivery was shown only by re-running the units) |
| Changes after that server test: staged access cutover and rollback, input checks, base packages, ownership-aware firewall with pruning and IPv6, agent opt-in, WireGuard-off mode, verifier changes, health monitor, restricted Netdata command, stricter Netdata key pin, encrypted DNS check and rollback, audit rules template | yes | the behaviour tests above (expressions evaluated, access tool run against simulated commands, verifier logic run against status text), YAML and generated-reference checks, and a structural check that no task overwrites an earlier registered result when it is skipped | a local Linux container (Python 3.12, the pinned ansible-core and tools, run as an ordinary user): the full test suites, ansible-lint at the production profile on the new roles, yamllint, shellcheck, the collection build and install, the syntax check of the three playbooks, and the privacy scan of the working tree and history pass; actionlint reports one style note (SC2015) on an existing line of the docs workflow. The `ufw_baseline` role was also run for real against UFW 0.36.2 in throwaway Debian and Ubuntu 26.04 containers (no systemd, so no services): rules and their comments, repeat runs that change nothing, pruning of a removed service while an unowned rule stays, removal of the temporary rule by the access tool's own function, and legacy rules without the comment taking it. That run found and fixed a crash on every default first run. No full host was involved | everything on a real host: the first-run flow end to end, the rollback timer, the key restriction applied by `confirm`, `who` output of a real SSH session, fail2ban on a fresh image, `sysstat-collect` units and the `sa1` path, the DNS check and rollback, and CI's own run of ansible-lint on the new roles (it passed in the local Linux container) |
| Collection build and install | yes | | the corrected build was inspected on the server (all role files and templates present, repository tooling excluded, licence and metadata correct) and installed into an empty path with the playbooks passing the syntax check by fully qualified name, using ansible-core 2.20.1; the clean-install CI job passed on GitHub on the last pushed commit | the clean-install job for the new roles and playbook changes |
| Repository enforcement | yes | all enforcement tests, hooks end to end | the Unix permission test, ACL unit tests, no_log and redaction tests ran on the server (the scanner and hooks end-to-end suites did not: they need gpg and Gitleaks) | the full suites on GitHub's runners after the latest scanner and policy changes |
| Push shape (one commit, one push) | yes | tests with real pushes into disposable bare repositories | the same tests ran on the server (git and dash) | the CI range check on GitHub for a squash-merged commit |
| GitHub workflows | yes | workflow linting (actionlint) | CI, docs, commit format and the Pages publishing ran on GitHub; on the last pushed commit the clean-install and ansible-lint jobs passed, while YAML lint and one scanner test failed (both fixed locally and checked on Windows and in a local Linux container, not yet pushed) | the two-stage Pages publishing (archive, then publish), the release workflow (needs a tag), the converge workflow |
| Converge workflow and `tests/e2e/run.sh` | yes | actionlint, shellcheck, and a full run of the script in a throwaway systemd container (Ubuntu 24.04) without the `auditd` role: first run, rerun with no changes, rollback by the real timer, confirm over a real SSH terminal from a tunnel-network address, key restriction after the confirmation, key-only SSH | | the workflow has not run on GitHub yet; whether `auditd`, WireGuard and sysctl work on the runner's kernel is only known after its first run |
| VM-level test script (now with the staged cutover and rollback steps) | yes | shell syntax and lint only | | has never run |
| ansible-lint | yes, enforced in CI | cannot run on Windows | passes at the production profile on the test server and in CI on the last pushed commit; the new roles and tasks also pass in a local Linux container | CI's run on the new roles and tasks |
| Documentation build | yes | Zensical (hash-checked install) and MkDocs with the pinned requirements (Windows, Python 3.10), the rendered-site check, the theme toggle and a phone-width layout in a browser | both builds passed on GitHub's runner with the earlier pins | the hash-pinned requirements and the rendered-site check on the runner |

## Resource measurements

Memory, CPU, I/O and per-component cost were measured on the same server, with the method and limits written up in [Hardware requirements](../concepts/hardware-requirements.md). They are one machine and short windows; no workload overhead is claimed. The health check and the other additions were not part of that measurement.

## Outstanding on a disposable Linux machine

These still need a VM that can be reset, never a server you care about: a clean-slate run with the pinned pip ansible-core, the whole first-run flow including a cutover that is confirmed and one that is not (to watch the rollback), IPv6, encrypted DNS under load, a reboot against a real notification endpoint, and a long-running soak test.

## When a test fails

Fix the cause. Do not weaken the test, the scanner or a check to get a green result.
