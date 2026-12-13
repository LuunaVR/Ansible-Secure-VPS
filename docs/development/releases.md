# Releases

Nothing is released without the maintainer's review. A release is a draft that the maintainer publishes by hand.

## Versioning

The collection follows semantic versioning (`major.minor.patch`). The version lives in `galaxy.yml`. Consumers pin a full commit id, not a tag, so a moved or re-created tag cannot change what they install; the tag is kept as a comment next to the commit id.

## Changelog

`CHANGELOG.md` lists changes under these headings, in this order, omitting empty ones: Added, Updated, Fixed, Removed.

## Preparing a release

1. Update `CHANGELOG.md` and the version in `galaxy.yml`, and run `python3 tools/generate_reference.py` if variables changed.
2. Run `sh scripts/preflight.sh` and the full test suite, check that the `converge` workflow passed on the pull request, and run the first-run flow on a disposable server (see [Testing](testing.md)).
3. Scan the release notes, the changelog and the build artifacts for secrets and identifying information, including file metadata. The privacy scan covers the repository contents; the release workflow scans the built archive.
4. The changes reach `main` through a pull request that only the maintainer merges, never with the button on the website: GitHub stamps a web merge with the time zone the browser last reported, which would publish the maintainer's. Merge through the API with an explicit UTC time zone instead, naming the reviewed head commit so nothing newer is merged by accident:

    ```sh
    gh api -X PUT 'repos/{owner}/{repo}/pulls/N/merge' -H 'Time-Zone: Etc/UTC' \
      -f merge_method=squash -f sha=HEAD_SHA -f commit_title='type: subject (#N)'
    ```

    Check the merge commit right away (`git fetch` and `git log -1 --format='%ad %cd' --date=iso-strict origin/main` must end in `Z`); the commit-format workflow also fails on a merge commit that is not in UTC. The maintainer then tags the merged commit `vX.Y.Z`, approves the tag push (`scripts/approve-push.sh vX.Y.Z`) and pushes the tag alone.

## What the release workflow does

When a tag named `v*` is pushed, the `release` workflow builds the collection archive and a `SHA256SUMS` file, scans the archive contents, and creates a **draft** release with both attached. It never publishes. The maintainer reviews the draft and publishes it.

Publishing the collection to Ansible Galaxy or any other registry also counts as a release and needs the maintainer's explicit approval; this project does not publish there automatically.

## After a release

Consumers update their pin to the new commit id and follow [Keep the baseline up to date](../how-to/keep-the-baseline-up-to-date.md).

## Before the repository becomes public

Each step needs the maintainer's explicit approval; none of it happens automatically.

1. Scan every commit ever pushed, all refs, tags, releases, Actions logs, wikis and issues. Include the hidden pull request refs (`refs/pull/*`, which GitHub keeps even for closed pull requests and which cannot be removed) and the `pages` branch, whose bot commits are unsigned by design. Treat anything ever pushed as permanent. Decide which of the wiki, Projects and Issues to leave enabled; an empty one is still a place for content once the repository is public.
2. Enable private vulnerability reporting (approved): on GitHub open the repository, **Settings**, then **Code security** (labelled **Advanced Security** or **Security** in some layouts), find **Private vulnerability reporting** and choose **Enable**. It needs repository admin rights. It reaches outside reporters only once the repository is public. `SECURITY.md` describes it.
3. Settings: squash-only merging, Dependabot, workflow permissions and `main` protection are already set (see the enforcement page). When the repository becomes public, re-read them, and set **Settings, Actions, General, Fork pull request workflows** to require approval for outside contributors (the private-repository behaviour of not running fork workflows no longer applies).
4. Confirm the licence file, `galaxy.yml` and the third-party notices are consistent: AGPL-3.0-only.
5. Change the visibility only on the maintainer's explicit instruction.
6. GitHub Pages: the `pages` branch exists and the docs workflow maintains it. Pages is enabled in the repository settings (source: branch `pages`, root folder) and serves its site publicly even while the repository itself is private, so every push to `main` republishes the documentation. Confirm that the first automatic update after a push to `main` reaches the site; the workflow's build request is best effort and unverified until then.
