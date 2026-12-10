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
| Roles and playbooks | yes | static checks, collection tests | applied and re-applied on the server; the verifier passes all checks | convergence on a clean machine, VM-level test, reboot test of a fresh install |
| Collection build and install | yes | | clean install of an earlier build with the distribution's ansible-core | the clean-install CI job (pip, pinned ansible-core) |
| Repository enforcement | yes | all enforcement tests, hooks end to end | the Unix permission test, ACL unit tests, no_log and redaction tests ran on the server (the scanner and hooks end-to-end suites did not: they need gpg and Gitleaks) | the full suites on GitHub's runners |
| Push shape (one commit, one push) | yes | tests with real pushes into disposable bare repositories | the same tests ran on the server (git and dash) | the CI range check on GitHub |
| GitHub workflows (CI, commit format, docs, release) | yes | workflow linting only | | every workflow run on GitHub |
| Converge workflow | yes (experimental) | | | has never run |
| VM-level test script | yes | shell syntax and lint only | | has never run |
| ansible-lint | configuration drafted | cannot run on Windows | | not yet run anywhere, so it is advisory in CI |
| Documentation build | yes | Zensical and MkDocs with the pinned requirements | | the CI environment |

## When a test fails

Fix the cause. Do not weaken the test, the scanner or a check to get a green result.
