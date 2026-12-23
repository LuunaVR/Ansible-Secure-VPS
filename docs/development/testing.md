# Testing

The collection is tested at four levels. The first three run in CI; the last is a run on a disposable server at a provider, by hand before a release.

| Level | What it proves | Where it runs |
|---|---|---|
| Static and unit tests | Variable specifications match defaults, the reference is not stale, the examples use documented variables, the roles' own conditions and templates behave as specified (see below), the notification agent logic and the repository tooling behave as specified, the documentation site tools catch what they exist for | CI and any machine with Python |
| Syntax and lint | Playbooks and roles parse, shell scripts and workflows are clean, YAML is well formed | CI |
| Convergence | The baseline applies, a second run changes nothing, the access cutover, its automatic rollback and its confirmation work, and the firewall and SSH are as expected | The converge workflow on a GitHub runner (pull requests, weekly, on demand) or a disposable container |
| Real server | What only a provider's server shows: the provider's image, the first-run flow as a user follows it, the tunnel from another machine, monitoring and the verifier | A disposable server, by hand before a release |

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
- **Access tool** (`tests/collection/test_access_cutover.py`): the `secure-vps-access` template is rendered and run with bash against fake `ufw`, `ss`, `who`, `passwd`, `systemctl` and `sshd` commands (the sudo environment is simulated). Rollback restores the previous drop-in (or removes it when there was none), never touches the firewall, and the timer acts only after the deadline. `confirm` refuses a session that is not through the tunnel, an address the key restriction would lock out, a missing sudo or terminal, and changes nothing when it refuses; it applies the restriction, removes only the temporary rule (highest number first) and cancels the rollback when it succeeds.
- **Verification** (`tests/collection/test_verifier.py`): the real script's exposure and stale-rule logic is cut out of the script and run against firewall status text: a declared public service is expected, a declared tunnel-only one does not excuse a public rule, stale tunnel rules are found.
- **Monitoring** (`tests/monitoring`): the rendered `security.json`, an unconfigured Discord channel (quiet, no crash, nothing recorded as announced), the health check (independent of the security watcher and the heartbeat), and the Netdata command (system channel only, Netdata keys only, cleaned texts, every misuse refused).
- **Documentation tools** (`tests/docs`): the rendered-site checker against synthetic pages, including the exact failure that broke the code blocks, and the safe unpacking of the site archive. The page scripts run in node on a small stand-in for the browser (`page_harness.js`): the setup page walked to the end and saved as Markdown and PDF, with the webhook and ping links never in the files, and the random example addresses on the guide pages. These tests are skipped when node is not installed. Another test checks that the release the setup page installs has everything the page uses; it needs the full Git history and the tags.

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

## Real-server test

Before a release the maintainer runs the first-run flow on a disposable server at a provider (never on a server you care about), as the [getting-started guide](../getting-started/prerequisites.md) describes it:

1. Reinstall the server from the provider's panel with an SSH key for root.
2. Install `ansible-core`, install the collection from a build of the release candidate, and write the variables.
3. Run the `tunnel` playbook, set up a second machine with the server key from `/etc/wireguard/wg0.pub`, and check that it reaches the server's tunnel address.
4. Preview the baseline with `--check`, apply it, and straight away, from the second machine, log in as the administrator through the tunnel and run `sudo secure-vps-access confirm`, choosing the password.
5. Apply the baseline again (it must change nothing), apply the monitoring playbook until nothing changes, then run `verify`.

At least once per change to the access tool, the cutover is also left unconfirmed until its deadline, to watch the automatic rollback restore the previous SSH configuration.

## Verification status

This is what has actually been done for this release. Nothing outstanding is implied to be verified.

| Area | Verified | Not yet run |
|---|---|---|
| The whole first-run flow on a real server | A fresh Ubuntu 26.04.1 server at a provider (1 vCPU, 1 GB), the distribution's ansible-core 2.20.1, the collection installed from a build, run on the server itself as the guides describe: preview (`failed=0`), baseline (37 changes in about 2 minutes), a repeat run with no changes, the server key read with `secure-vps-access status`, confirmation through a real WireGuard tunnel from another machine with the password chosen at the prompt, the monitoring preview, the monitoring playbook with Netdata (23 changes), repeat runs with no changes, and `verify` with 53 passed and 0 failed. Later runs were made as the administrator with `sudo -i`, as the guides now say. The flow has since run on a server at a second provider too | Other distributions and Ubuntu releases, remote-controller mode |
| The 0.1.2 changes (see the changelog) | The same kind of freshly reinstalled server (Ubuntu 26.04.1, a provider that assigns the address by DHCP and ships ufw switched on), run as the setup page describes: the install commands, the `tunnel` playbook with a second machine connecting through it using the page's device lines, a preview with no errors, the apply, the confirmation through the tunnel, repeat runs settling at no changes, the monitoring playbook with Netdata and encrypted DNS, `verify` with 60 passed and 0 failed without any listener setting, the watcher leaving out the DHCP client's port, a rerun with another tunnel network stopping before any change, and `verify` after a reboot. The run found an unquoted condition in the new firewall step, fixed before the release | The package lock wait (the server's own updates had already finished), the provider firewall step, and the verification script reading the tunnel network by itself when it is run by hand |
| The 0.1.3 changes (see the changelog) | A freshly reinstalled server (Ubuntu 26.04.1) with a second machine as the WireGuard device, with Netdata, encrypted DNS and the dev account: the stop before any change on the image's plain `/etc/resolv.conf`, the tunnel, a preview with no errors, the apply, the confirmation through the tunnel, the first monitoring setup without a false alert, `verify` with 75 passed and 0 failed before and after a reboot, and repeat runs with no changes. With the real audit log, fail2ban and firewall: the alerts for a ban, an SSH setting, an account and a new listener, messages kept while the endpoint could not be reached and sent late, and a `ufw limit` rule failing the verification. The interrupted runs, the rollbacks and the run without a tunnel were tested in containers on Ubuntu 26.04 and 24.04 | The provider firewall step, a server without a tunnel at a provider |
| Automatic rollback | An unconfirmed cutover on a real server: the timer restored the previous SSH configuration 14 seconds after the deadline, and root key login worked again | |
| What the first real-server runs found and fixed | The administrator had no password and no way to read the tunnel key; `confirm` could not identify the session on Ubuntu 26.04 (no login record); the image ships `ntfs-3g` setuid; the baseline preview stopped at the WireGuard key generation and the monitoring preview at the Netdata package on a fresh host | |
| Convergence on a GitHub runner | The `converge` workflow passes: first run, repeat run, key login, refused password login, the rollback by the real timer, confirmation through the tunnel network, the key restriction and the firewall | |
| Unit and behaviour tests | All suites pass on CI and locally (see above) | |
| Collection build and install | The clean-install CI job, and the build installed on the test server | |
| Lint | ansible-lint (production profile), yamllint, shellcheck and actionlint pass in CI | |
| Documentation build | MkDocs and Zensical builds and the rendered-site check pass in CI | |
| Release workflow | It built the archive, the checksums and the draft of every release up to 0.1.2, in one job; the two-job version runs for the first time with the next release | |
| Long-term behaviour | Repeat runs and a reboot of an earlier test server | IPv6 on a real server, weeks of runtime, a reboot against a real notification endpoint |

## Resource measurements

Memory, CPU, I/O and per-component cost were measured on the same server, with the method and limits written up in [Hardware requirements](../concepts/hardware-requirements.md). They are one machine and short windows; no workload overhead is claimed. The health check and the other additions were not part of that measurement.

## Outstanding

IPv6 on a real server, other distributions and Ubuntu releases, remote-controller mode, a long-running soak test, and a reboot against a real notification endpoint. Run them on a disposable server, never on one you care about.

## When a test fails

Fix the cause. Do not weaken the test, the scanner or a check to get a green result.
