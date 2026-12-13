# Enforcement

This repository keeps real values and secrets out of git with layers that do not rely on each other. A hook can be bypassed technically, so the process never depends on hooks alone: CI repeats every check that does not need private values, `scripts/doctor.sh` verifies that the local layers are active, and the instruction files for coding agents forbid bypassing any of it.

## The layers

| Layer | What it does | Where |
|---|---|---|
| Ignore rules | Local configuration, credentials, secrets, diagnostics, generated sensitive files and agent files are never tracked | `.gitignore` |
| Pre-commit hook | Scans the staged snapshot (the index, not the working tree) and the commit identity | `.githooks/pre-commit` |
| Commit-message hook | One lowercase `type: subject` line, at most seven words, no commas | `.githooks/commit-msg` |
| Pre-push hook | Checks refs, every outgoing commit, signatures, identity and the full privacy scan of the outgoing history | `.githooks/pre-push` |
| Preflight | The same gate on demand, independent of the hooks | `scripts/preflight.sh` |
| Doctor | Verifies that hooks, scanners, configuration, ignore rules and identity are active; fails closed | `scripts/doctor.sh` |
| CI | Repeats the privacy scan, history scan, tests and the commit identity and push-shape checks without private values (the commit message rule is local only) | `.github/workflows/` |
| Agent instructions | Forbid bypassing enforcement and name the commands to use. They are never tracked, not even as a template: the owner's global rules apply, and the repository-specific file is an untracked `CLAUDE.md` kept from a local master in `local/` | the owner's global rules and the ignored `CLAUDE.md` |

## What the scanner looks for

`scripts/privacy_scan.py` applies generic rules (addresses, non-allowed domains, ports in context, tokens, webhook URLs, key material, personal paths and file types) and a tracked policy (`.privacy-policy.json`: approved public names, forbidden terms that are generic enough to name, allowed domains and standard ports). It then runs Gitleaks on a temporary copy of exactly the files that would be published.

A term that is itself private (a hosting provider, the name of a private repository) does not belong in the tracked policy, because listing it there publishes it. Such terms go in the untracked `local/forbidden-terms.txt` (one per line); the scanner judges them by exactly the same rule as the tracked `forbidden_terms`. A pattern that needs a regular expression goes in `local/private-patterns.txt` instead.

Private values are never written into the tracked configuration. At run time the scanner derives them from the untracked `local/environment`, `local/inventory`, `local/secrets` and `local/generated` folders, from `local/private-patterns.txt`, from the same folders of related repositories listed in the untracked `local/related-repos.txt` (so a value that belongs to one repository cannot be published from another), and from the operating system account and host name (skipped on CI runners). Output names the rule and the file and line, never the matched text; `--explain` also names the private source (file and key, never the value).

### What the scanner does not treat as private

A few generic settings would otherwise match everywhere (a label such as "Disk Write Latency", a component name such as "heartbeat", a CSV column name, a public key fingerprint, a version number). Values under the keys that hold them are exempt only when they have the generic shape for that key: ordinary words, a lower-case column name, a hexadecimal fingerprint. A value that looks like an identifier (a run of four digits, a dot, a colon, an at sign, a URL) is still private wherever it appears, so a real value cannot be hidden by writing it under an exempt key. Phrases also yield their identifying words on their own, inline lists are split into elements, and path segments that identify something are derived. Well-known public resolver addresses, public key algorithm names and standard system paths are generic. Regression tests cover sensitive values under exempt keys, inside otherwise generic text, in inline lists and in paths.

## One commit, one push

Each approved body of work is exactly one cohesive commit per repository and one corresponding push, for initial implementations and for every later change. A commit approval is never a push approval. The pre-push hook (`scripts/push_shape.py`, step 1b) enforces the shape of every push, alongside the content scans:

- **A separate approval record for each push.** After the owner approves the exact push, `scripts/approve-push.sh <branch-or-tag>` records the approval for that ref and that commit in the repository's `.git/push-approvals/` folder. It is good for one push; it is used up when every check passes, and a refused push does not use it up.
- **Exactly one new commit.** An update to an existing branch must bring exactly one commit that the remote does not have. A new branch brings one, or none when it points at a commit the remote already has. A tag may point at an already pushed commit or carry the one approved commit. The first push of a repository therefore must be a single commit.
- **Linear and fast-forward.** A merge commit is refused, and so is a forced or rewritten update.
- **One branch per push.** Two branches with content cannot go together; tags may accompany the branch.
- **Only branches and tags.** Other refs are refused (checkpoint refs and the like are also refused by the ref check).
- **Deletions** of a remote ref need their own approval record (`scripts/approve-push.sh --delete refs/heads/name`).
- **Exceptions are explicit.** `scripts/approve-push.sh <ref> --exception "reason"` allows a push that breaks the shape (a history import, a forced update the owner approved). The reason is printed loudly during the push. Use it only with the owner's explicit reason.
- **Fail closed.** A remote tip this clone does not have, a git error or a missing record stops the push. Run `git fetch` and integrate first.

Existing remote history, branch creation, tags and routine maintenance work within these rules: a new branch off pushed history carries one commit, tags on pushed commits carry none, and a repository's maintenance that needs more than one commit is an explicit, reasoned exception.

### What it cannot do

A hook can be bypassed technically (`--no-verify`, another git binary, a different clone), and an approval record is a file that anyone with access to the repository can create. The records make approval a separate, deliberate, visible step and block accidental or reflexive pushes; they are not a lock against someone who ignores the rules. That is why the same range is checked again in CI (`push_shape.py range`, in the commit-format workflow), which reports a push that brought more than one commit or a merge, and why the instructions for coding agents forbid creating an approval or an exception without the owner's explicit approval of that exact push. The number of pushes cannot be counted by a hook: repeatedly pushing single commits of one body of work passes every check and is prevented only by that instruction and by review.

## The generated website (the `pages` branch)

The `pages` branch holds the generated documentation site and nothing else. It is an orphan branch (no source history), kept up to date by the docs workflow, and the maintainer switches GitHub Pages on for it in the repository settings. Generated output cannot be judged like source: it is full of standard markup addresses (XML namespaces) and minified vendor code, and an orphan tree has no policy or private values of its own. So the scanner has one narrow, declared mode for it:

- **It only applies to a branch that the tracked policy names** (`generated_site_branches` in `.privacy-policy.json`), in a linked worktree of the main checkout, or to a pushed commit that is the tip of such a branch. A branch called `pages` in a repository whose policy does not name it, any other branch, and the main checkout itself are always scanned in the normal strict mode.
- **The policy and the ignored private values come from the main checkout**, so every private value of the environment is still matched in the generated files. Nothing about the strict rules is loosened for source.
- **Only static web files are accepted** (`generated_site_extensions`, plus `.nojekyll` and `LICENSE`). A script, a workflow, a configuration file or anything else on that branch is a finding.
- **Two generic rules are relaxed, narrowly:** a few standard addresses are allowed in the generated pages (`generated_site_allowed_domains`: the XML namespace and licence-comment addresses the generator writes), and the generic domain and IP-address rules are not applied to the minified `.js` and `.css` vendor bundles. The private-value rules and Gitleaks apply to those files like any other.
- **The commit and push hooks run unchanged.** The orphan tree has no `.githooks` folder, so a commit there must run the real hooks of the main checkout (`git -c core.hooksPath=<absolute path of the main checkout's .githooks> commit …`); the push is made from the main checkout. Neither step skips a check.

The docs workflow publishes to `pages` in two separated stages (see [Documentation](documentation.md#the-site-generator)): an `archive` job with a read-only token installs the hash-pinned generator, builds and checks the site, and uploads one archive with its digest; the `publish` job, which is the only one that can write, installs no package and runs no generator. It verifies the digest, unpacks the archive refusing anything that is not plain static content, runs the scan above, and commits to `pages` as the workflow's own identity, unsigned. That is the one deliberate exception to the personal identity, signing and approval rules, and it applies to the `pages` branch only: the workflow token is read-only everywhere else, `main` is protected and never touched by it, its pushes are fast-forwards, and the token is handed to only the two steps that talk to GitHub. GitHub does not start a Pages build for a push made with the workflow token, so the job also asks for a build through the Pages API; that request is best effort (see the workflow).

## Contributors and the maintainer's rules

The commit identity, UTC, signing, message and one-commit-per-push rules are the maintainer's own. The git hooks enforce them on the maintainer's machine. In CI the commit-format workflow runs only for pushes to `main`, not for pull requests, so a contributor follows none of them. The commit message rule is enforced only by the local hooks: CI does not check messages, so a message can never make `main` fail. Only the maintainer can merge into `main`, through the API with a UTC time zone (see [Releases](releases.md)), and writes the squash commit's title. A commit that GitHub itself created for a merged pull request (its committer is GitHub, its author is the contributor) is not judged on identity in that report (`repo_policy.py commits --allow-github-web-commits`), but its timestamps must still be UTC: GitHub stamps a merge made in the web interface with the merging person's last known time zone, which would publish the maintainer's. The local hooks never use that allowance. Privacy still applies to everyone: the privacy scan and Gitleaks run on every pull request.

## Windows permissions

On Windows the Unix permission bits mean nothing, so `scripts/windows_acl.py` inspects the real access control lists of `local/` with `icacls` (read-only; it never changes a permission). It **fails** when an allow entry gives access to Everyone, Users, Authenticated Users, Interactive, Network, Guests, Anonymous or an account other than the current user, SYSTEM and Administrators. It reports two inherited conditions as **warnings**, because they are normal for a user profile and grant no real access to another user: the sandboxed "application packages" principals, and an orphaned entry, a security identifier that no account on this computer maps to any more (typically left over from a migrated or reinstalled profile). An orphaned entry cannot be used to log in here, so it is not an insecure grant; removing it means disabling inheritance on the folder, which changes otherwise working permissions, so it is left alone unless you decide otherwise. An inspector that cannot run, or output that cannot be parsed, fails the check.

## Repository settings on GitHub

Set through the GitHub API and read back; the repository stays private.

- **Merging:** squash merging only (merge commits and rebase merging are off, auto-merge is off, so a Dependabot pull request is never merged automatically).
- **Dependencies:** the dependency graph, Dependabot alerts and Dependabot security updates are on (free features). Security updates can open pull requests; nothing merges them automatically.
- **Workflows:** the default token is read-only and Actions cannot approve pull requests. For private repositories, workflows from fork pull requests do not run at all.
- **Branch `main`:** no force pushes, no deletion, signed commits required, linear history required, and enforced for administrators. A ruleset also requires a pull request (squash only, no approval needed) and these checks: Privacy Scan, Tests, Shell Lint, Lint Workflows, YAML Lint and Collection Clean Install. Administrators may bypass it only through a pull request, never with a direct push. Only people with write access can merge, and the maintainer is the only one; the maintainer merges through the API with a UTC time zone and writes the squash commit's title, and CI does not check the message (it does check that the merge commit is in UTC). Because administrators are bound by the protection too, an approved history rewrite means removing the protection first, then restoring it.
- **GitHub Pages:** on, serving the `pages` branch (see above).
- **Not enabled:** secret scanning and code scanning (paid for private repositories), private vulnerability reporting (public repositories only).

## Fail-closed behaviour

A missing scanner, an invalid private pattern, an unreadable policy or a failed check stops the operation with a non-zero exit code. Nothing is treated as passed because a check could not run.

## Verification matrix

Every requirement is covered by a test that uses synthetic canary values only.

| Requirement | Test |
|---|---|
| Agent instruction files cannot be committed | `AgentInstructionTests`, `FileRuleTests.test_path_rules` |
| A local agent instruction file is present and ignored (doctor warns when it is missing) | `AgentInstructionTests.test_local_agent_instructions_are_ignored_and_never_tracked` |
| Ignore rules cover local configuration, credentials, secrets, diagnostics and generated files, do not hide tracked content, and a missing or over-broad rule is detected | `IgnoreRuleTests` |
| Pre-commit scans the staged snapshot, not the working tree | `StagedContentTests.test_a_secret_only_in_the_index_is_caught_although_the_working_tree_is_clean`, `test_the_pre_commit_hook_blocks_a_staged_secret`, `GitModeTests.test_staged_scan_reads_the_index_not_the_working_tree` |
| Force-added ignored files and accidentally staged sensitive files are detected | `StagedContentTests.test_force_added_and_accidentally_staged_sensitive_files_are_refused`, `GitModeTests.test_force_added_ignored_file_is_refused` |
| Pre-push scans outgoing commits, refs and history, including content a later commit removed | `HookEndToEnd.test_5_*`, `test_8_a_secret_in_history_blocks_the_push_even_if_removed_later`, `GitModeTests.test_pushed_scan_includes_a_file_that_a_later_commit_removes` |
| Identity scanning works without real values in tracked configuration | `IdentityScanningTests` (values in every local file form; the tracked scanner files contain no private value; generic rules without private values) |
| Values of a related repository are private here too, and a listed repository that is missing fails | `GitModeTests.test_values_of_a_related_repository_are_private_here_too` |
| Sensitive values under exempt keys, inside generic text, in inline lists, paths and bare URLs are still caught | `GitModeTests.test_exempt_keys_never_hide_a_value_that_looks_like_an_identifier`, `test_generic_values_under_exempt_keys_stay_exempt`, `test_a_real_value_inside_generic_text_is_caught_on_its_own`, `test_inline_lists_and_paths_are_not_skipped`, `test_a_bare_url_in_a_local_file_is_private_and_its_token_leaks_on_its_own` |
| Windows ACLs of `local/` are inspected natively (Everyone, Users, other accounts detected; an inspector that cannot run fails) | `scripts/tests/test_windows_acl.py` (SDDL unit tests everywhere; a real folder shared with Everyone on Windows) |
| Sensitive tasks keep `no_log` and no diffs; the verifier withholds failure details | `tests/collection/test_no_log.py` |
| Output, CI logs and failures cannot disclose values | `OutputDisclosureTests`, `FileRuleTests.test_findings_never_contain_the_matched_text`, `GitModeTests.test_invalid_private_pattern_is_reported_without_echoing_it` |
| A push needs its own approval; exactly one new commit; fast-forward; linear; one branch; only branches and tags; explicit reasoned exceptions | `scripts/tests/test_push_shape.py` (real pushes into disposable bare repositories) and `test_hooks_e2e.test_5_*`, `test_8_*` |
| Checkpoint refs cannot be published | `HookEndToEnd.test_6_agent_refs_and_mirror_pushes_are_refused`, `RefPolicyTests`, `PrivateRefTests` |
| A missing scanner, invalid configuration or failed check fails closed | `FailClosedTests`, `GitModeTests.test_missing_gitleaks_fails_closed_with_exit_code_2` |
| Commit messages, identity, UTC timestamps and signatures | `CommitMessageRuleTests`, `CommitPolicyTests`, `HookEndToEnd.test_1_*`, `test_2_*`, `test_7_*` |
| Local configuration templates, structure and Unix permissions | `scripts/tests/test_local_config.py` (the permission test needs Linux or macOS and runs in CI) |

Run them with:

```sh
python3 -I -m unittest discover -s scripts/tests -p "test_*.py"
```

## Local configuration

Only values belong in `local/environment`, `local/inventory`, `local/secrets` and `local/generated`: the scanner treats every scalar and every line of a file there as a private value. Free-form notes, measurement results and logs go in `local/notes` or `local/diagnostics`, which are not mined for values. A prose file in a value folder turns ordinary words and numbers into "private patterns" and produces hundreds of false findings.

The untracked `local/` folder holds anything environment-specific. `scripts/init-local.sh` creates it from the templates in `templates/local/` (never overwriting), `scripts/check-local.sh` verifies its structure by name only and reports permissions that are too open. Directories are `0700` and files `0600` on Linux and macOS.

## Rules for contributors and agents

- Never use `--no-verify`, change `core.hooksPath`, disable signing or edit the hooks, the scanner configuration or CI to make a check pass.
- Never force-add an ignored file.
- Never commit, push, tag or release without the maintainer's explicit approval of the exact action.
- Never push anything under `refs/agents/` or use `--mirror`.
