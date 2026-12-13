# Contributing

Thanks for taking an interest. This project hardens servers, so changes are reviewed carefully and kept small.

## Before you start

- Open an issue first for anything bigger than a typo or a small fix, so we agree on the direction before you spend time on it.
- This project is licensed under [AGPL-3.0-only](LICENSE). By submitting a contribution you agree that it is licensed under the same terms, you keep your copyright, and you confirm that you wrote it or otherwise have the right to submit it under those terms. There is no separate contributor agreement, and the maintainer gets no extra rights. Do not submit code you do not have the right to license under the AGPL (for example code under a licence that is incompatible with it).
- Never put a real address, domain, port you use, host name, account name, key, token or webhook URL in an issue, a pull request, a test or a log excerpt. Use the documentation ranges and `example.com`.

## Setting up

```sh
sh scripts/install-hooks.sh     # enables the repository's git hooks
sh scripts/install-tools.sh     # downloads the pinned scanners into .local/tools
sh scripts/doctor.sh            # confirms that the enforcement is active
```

Run `sh scripts/preflight.sh` before you open a pull request. It runs the privacy and secret scans, the tests and the checks that CI repeats. The git hooks and the commit identity checks (`install-hooks.sh`, `doctor.sh`) are the maintainer's own enforcement: as a contributor you can skip the hooks, but keep the privacy rules above.

## What a change needs

- **Roles.** Variables are defined once, in the role's `meta/argument_specs.yml`. After changing one, run `python tools/generate_reference.py` and include the regenerated reference and schema; CI fails on drift.
- **Behaviour changes** come with a test or a documented verification step, and an update to the documentation page that describes the behaviour.
- **Security-relevant changes** (access, firewall, authentication, secrets, monitoring) explain their reasoning in the pull request, and a new decision record is added under `docs/decisions/` when the choice is a lasting one.
- **One cohesive commit.** A pull request is one cohesive change and is squash-merged by the maintainer. You do not need to follow the maintainer's personal Git rules: use any commit messages, your own identity (a GitHub noreply address if you prefer to keep your e-mail private) and any time zone. Only the maintainer merges, and writes the squash commit message as `type: subject` (Conventional Commits, lowercase, one line); GitHub adds the pull request number, for example `(#2)`. The maintainer's own commits follow stricter rules (no commas, at most seven words including the type, signed, UTC); none of them apply to your pull request.

## Things that are refused

- Weakening a check, the scanner, the hooks or CI to make something pass.
- Bypassing the hooks (`--no-verify`) or force-adding ignored files.
- Third-party code or dependencies added without a licence that is compatible with the AGPL-3.0 and an entry in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Documentation

Pages under `docs/` are plain Markdown and independent of any site generator. Diagrams are written as Mermaid sources in `docs/assets/diagrams/` and published as light and dark PNG files; the pages embed the images, not the Mermaid text.
