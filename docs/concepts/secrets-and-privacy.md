# Secrets and Privacy

The collection is designed so that the repository, the logs and the messages the server sends contain nothing that identifies you or your server, and so that secrets exist only where they are needed.

## Where secrets live

| Secret | On the controller | On the server |
|---|---|---|
| Notification webhook URLs | A file you keep outside the repository (`monitoring_agent_webhooks_file`), one `NAME=URL` line per channel | `/etc/vpsmon/webhooks.env`, owner root, mode 0600 |
| Heartbeat ping URL | A file holding only the URL (`monitoring_agent_heartbeat_url_file`) | `/etc/vpsmon/heartbeat.url`, owner root, mode 0600 |
| WireGuard server private key | Never exists on the controller | Generated on the host, in memory only, written to the interface configuration (owner root, mode 0600) |
| WireGuard preshared keys | An optional file per peer (`psk_file`), read when the configuration is created | Inside the interface configuration only |
| SSH private keys | On your own devices only | Never. Only public keys are given to the roles. |
| Security watcher settings (account names, sources) | Variables in your untracked host variables | `/etc/vpsmon/security.json`, owner root, mode 0600 |

Variables that hold keys (`accounts_admin_pubkey`, `wireguard_bootstrap_peers`) accept public keys only. Never put a private key in a variable.

All real values belong in files that are not tracked by Git: your own host variables, your inventory and the secret files above. The repository contains placeholders only (documentation addresses such as `203.0.113.10`, `example.com` and an example tunnel network, which the website shows as a random private network on each visit).

## Never on a command line

Auditd records the arguments of every command run by a logged-in account, and process lists expose them to other users. A secret passed as an argument would therefore end up in the audit log and in the process table. The collection avoids this:

- the WireGuard private key is generated with `wg genkey` and handed to `wg pubkey` on standard input;
- the webhook and heartbeat URLs are copied as files and read by the tools from disk, and sent with the Python standard library rather than a command-line client;
- the Netdata alarm bridge receives only an alarm key and a title, never a URL.

When you install a secret by hand, pipe it to `install -m 0600` over standard input instead of passing it as an argument.

## Root-only files

Secret files and the monitoring state directory are owned by root with no access for others. The verification playbook checks the permissions of the secret files when the monitoring agent is expected. SSH key files are the exception by design: public keys are not secret, but they are root-owned so that an unprivileged account cannot add its own.

## Never logged

- Tasks that handle secret values run with `no_log`, so the values do not appear in Ansible output.
- Tasks that render files containing environment values (key files, the security configuration, the Netdata configuration) disable diff output, so a rendered file is never printed in a `--diff` run.
- The monitoring tools never write a webhook URL, a heartbeat URL or a secret to the journal. Delivery failures log only the channel name and the HTTP status.

## What the monitoring tools never send

Messages to Discord and requests to the heartbeat service never contain:

- the host name, the server's own addresses or any provider identifier;
- command lines or file contents;
- a footer or other fixed text that identifies the server.

They do contain what you need to act on: a user name, a source address of a login, a file path that changed, a listener port. Treat your Discord channels and the heartbeat account as sensitive for that reason.

!!! warning "Webhook and ping URLs are secrets"
    Any external service receiving a request, whether Discord or the heartbeat service, can see the server's public address, because that is how network connections work. Choose services you are comfortable with, and keep the webhook and ping URLs secret: anyone holding one can post to your channel or fake a heartbeat.

## Keeping a public repository clean

If you publish your own configuration repository, the same discipline applies:

- keep real values in git-ignored files and use placeholders in tracked ones;
- do not commit logs, screenshots or output that show addresses, host names, user names, absolute paths or time zones;
- scan every change before committing and every commit before pushing, and treat anything ever pushed as permanent;
- never commit machine-specific files, caches or tool downloads.

This repository ships its own checks (hooks, a privacy scan and CI) that enforce these rules for its own files.

## If a secret leaks

1. Rotate it at the source: delete and recreate the Discord webhook, create a new heartbeat check, regenerate the WireGuard key pair and preshared key.
2. Copy the new value to the controller-side file and run the monitoring playbook again.
3. Removing a value from Git history does not make it safe again. Assume it was copied.

## Output and logs

Tasks that carry environment-specific values or secrets (key files that include the tunnel address, firewall rule commands with ports and interface names, the WireGuard public key, notification and heartbeat URLs) are protected three ways: their arguments and results are hidden by `no_log` (controlled by the `secure_vps_no_log` variable, on by default), rendered files are never shown as diffs, and Ansible does not write their arguments to the target's log. A failed task therefore reports that its output is hidden instead of printing the value.

The verification script follows the same rule. When the playbook runs it, a failing check prints only its name and "details withheld", because the details would show account names, ports and listeners. Run `/usr/local/lib/secure-vps/verify-baseline.sh` by hand on the server, as root, to see the details. Turn `secure_vps_no_log` off only on a disposable host, to debug a failure; never on a real one.

Do not run the playbooks with `--diff` or with `-vvv` or higher: they print rendered files and variables. A test checks that the sensitive tasks keep their protection.

### The target's journal

Ansible modules log their arguments to the target's journal for every task that is not hidden. Those tasks carry generic names, paths and the configured account names, which already appear in the host's login and sudo logs, and the journal is local to the server. Every task that carries a secret or an environment-specific value is hidden with `no_log`, which also stops that logging, so keys, tunnel addresses, firewall rule commands, webhook and heartbeat URLs and the tunnel private key never reach the journal. Safe diagnostics remain: task names, change counts, the verifier's check names, and failure messages that carry counts only (for example "2 firewall rule command(s) failed", with details withheld).
