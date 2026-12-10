# Testing

The collection is tested at four levels. The first two run on every push in CI; the last two need a real or virtual machine and are run by hand before a release.

| Level | What it proves | Where it runs |
|---|---|---|
| Static and unit tests | Variable specifications match defaults, the reference is not stale, the examples use documented variables, the notification agent logic and the repository tooling behave as specified | CI and any machine with Python |
| Syntax and lint | Playbooks and roles parse, shell scripts and workflows are clean, YAML is well formed | CI |
| Convergence | The playbooks apply, a second run changes nothing, and the verifier passes | A disposable host or the manual converge workflow |
| VM-level tests | The behaviours that only a real machine shows: SSH settings, the firewall, WireGuard, systemd units and persistence across a reboot | A disposable virtual machine |

## Static and unit tests

```sh
python3 -I -m unittest discover -s tests/collection -p "test_*.py"  # the collection
python3 -I -m unittest discover -s tests/monitoring -p "test_*.py"  # the monitoring agent
python3 -I -m unittest discover -s scripts/tests -p "test_*.py"    # repository tooling and enforcement
python3 tools/generate_reference.py --check                        # the generated reference matches the role definitions
```

## Clean-install test

A consumer installs the collection from a build, not from the working tree. The CI job creates a fresh virtual environment with the pinned `ansible-core`, builds the collection with `ansible-galaxy collection build`, installs the tarball into an empty collections path, and runs `--syntax-check` on the shipped playbooks using their fully qualified names. This proves that every file a consumer needs is inside the build and that nothing depends on the repository layout.

## Convergence

On a disposable host, with variables from `examples/host_vars.yml` adjusted for the machine:

1. Preview with `--check`.
2. Apply `baseline`, then `monitoring`.
3. Apply both again and confirm `changed=0`.
4. Run `verify`.

The manual `converge` workflow does this on a GitHub-hosted runner. A runner is not a VM you control, so treat it as a smoke test of the roles, not as proof of how a real server behaves.

## VM-level tests

`tests/vm/run-vm-test.sh` runs on a throwaway virtual machine (for example on a local hypervisor, never on a server you care about) as root. It applies the playbooks, runs the verifier, checks the effective configuration directly rather than through the verifier, reboots, and checks again.

What it checks, independently of the verifier:

- SSH: `sshd -T` reports key-only login, no root login and the expected group; the hardening drop-in sorts first.
- Firewall: UFW is active with default deny, the tunnel port is allowed, SSH is allowed on the tunnel interface only, and unrelated rules are untouched.
- WireGuard: the interface is up, listens on the configured port and its configuration is private.
- systemd: the monitoring units and timers are enabled and active, and no unit is in a failed state.
- Persistence: all of the above still holds after a reboot.

Keep the hypervisor console open while it runs. The test changes how the machine accepts logins.

## Verification status

This is what has actually been done. Nothing outstanding is implied to be verified.

| Area | Implemented | Tested locally (Windows) | Independently verified (Linux server) | Not yet run |
|---|---|---|---|---|
| Roles and playbooks | yes | static checks, collection tests | provisioned a fresh Ubuntu 26.04.1 server (1 vCPU, 950 MB) through the real collection workflow: baseline and monitoring applied, the verifier passes (51 of 52; the one failure is the test's own firewall rule), re-runs change nothing, a hand-made drift, a disabled firewall, a removed SSH hardening file and a stopped fail2ban are all corrected by one run, the stack survives a reboot, key-only SSH and the group restrictions behave as documented, the WireGuard tunnel completes a handshake and carries traffic (also after a reboot), the agent kill switch works, and the firewall closes the public ports as expected (checked from outside) | a VM-level test on the Proxmox host, IPv6, encrypted DNS, weeks of runtime, and a reboot against a real notification endpoint (the test receiver's name was lost at boot, so boot-time delivery was shown only by re-running the units) |
| Collection build and install | yes | | the corrected build was inspected on the server (all role files and templates present, repository tooling excluded, licence and metadata correct) and installed into an empty path with the playbooks passing the syntax check by fully qualified name, using ansible-core 2.20.1 on the server's Python | the clean-install CI job after the correction, on CI's Python |
| Repository enforcement | yes | all enforcement tests, hooks end to end | the Unix permission test, ACL unit tests, no_log and redaction tests ran on the server (the scanner and hooks end-to-end suites did not: they need gpg and Gitleaks) | the full suites on GitHub's runners |
| Push shape (one commit, one push) | yes | tests with real pushes into disposable bare repositories | the same tests ran on the server (git and dash) | the CI range check on GitHub |
| GitHub workflows (CI, commit format, docs) | yes | workflow linting | CI tests, privacy scan, shell, workflow and YAML lint, commit format (including the push-shape range check) and both documentation builds passed on GitHub; the clean-install job failed at my own packaging check (corrected locally, not yet pushed) | the corrected clean-install job, the release workflow (needs a tag), the converge workflow |
| Converge workflow | yes (experimental) | | | has never run |
| VM-level test script | yes | shell syntax and lint only | | has never run |
| ansible-lint | yes, enforced in CI | cannot run on Windows | passes at the production profile (0 failures, 79 files) on the test server with the pinned versions; the findings it raised were fixed | the first CI run after the next push |
| Documentation build | yes | Zensical and MkDocs with the pinned requirements (Windows, Python 3.10) | both builds passed on GitHub's runner with the pinned requirements; the runner's Python version was not printed (the workflow now prints it) | none |

## Resource measurements

Memory, CPU, I/O and per-component cost were measured on the same server, with the method and limits written up in [Hardware requirements](../concepts/hardware-requirements.md). They are one machine and short windows; no workload overhead is claimed.

## Outstanding on a disposable Linux machine

These still need a VM that can be reset, never the production server: a clean-slate run on the Proxmox VM with the pinned pip ansible-core, IPv6, encrypted DNS under load, a reboot against a real notification endpoint, and a long-running soak test.

## When a test fails

Fix the cause. Do not weaken the test, the scanner or a check to get a green result.
