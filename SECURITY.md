# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting: on the repository's Security tab choose "Report a vulnerability". Include what you found, how to reproduce it, and which version or commit you tested. Do not include real server addresses, keys or credentials.

Private vulnerability reporting is available to outside reporters once the repository is public. While the repository is private there is no outside reporting channel.

If the "Report a vulnerability" button is missing, open a public issue that says only that you have a security report and asks for a private channel. Do not put any details in it.

You can expect an acknowledgement, and a fix or a decision as soon as the maintainer is able to provide one. This is a one-person project without a service-level commitment.

## Scope

In scope: the roles, playbooks, scripts and templates in this repository, and the defaults they apply to a server.

Out of scope: the security of your hosting provider, of the workloads you run on top of the baseline, and of the third-party software the collection installs (report those upstream).

## Supported versions

Only the latest release receives fixes.

## Handling of secrets

The repository holds no secrets. Webhook URLs, heartbeat URLs and keys are supplied by the user at deploy time from files that are never committed. If you find a real secret or a real environment value in this repository, report it privately as above.
