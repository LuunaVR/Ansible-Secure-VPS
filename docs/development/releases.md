# Releases

## Versioning

The collection follows semantic versioning (`major.minor.patch`). The version lives in `galaxy.yml`. Consumers pin a full commit id, not a tag, so a moved or re-created tag cannot change what they install; the tag is kept as a comment next to the commit id.

## Changelog

`CHANGELOG.md` lists changes under these headings, in this order, omitting empty ones: Added, Updated, Fixed, Removed.

## What a release contains

Each release on GitHub carries the collection archive and a `SHA256SUMS` file for it. A job without write access builds, scans and tests the archive, with packages pinned by hash; a second job, which installs nothing, checks it and creates the draft.

## After a release

Set `tag` and `commit` in `docs/assets/javascripts/setup-release.js` to the new release, so the setup page installs it. The tests fail when the setup page uses something that this release does not have, for example a new setting, so a change to the page that needs new code waits for the release that contains it.

Consumers update their pin to the new commit id and follow [Keep the baseline up to date](../how-to/keep-the-baseline-up-to-date.md).
