# Compatibility

What this version of the collection supports and what has been tested.

| Item | Status |
|---|---|
| Collection version | 0.1.3 |
| Licence | [AGPL-3.0-only](https://github.com/LuunaVR/Ansible-Secure-VPS/blob/main/LICENSE) |
| Tested operating system | Ubuntu 26.04, on servers at two providers |
| Tested ansible-core | 2.20.1 on a server, 2.20.12 in CI (2.20.7 or newer is recommended, 2.20.0 is the minimum) |
| Local mode (run on the server itself) | Tested on a real server and on a GitHub runner, including the staged access cutover and its automatic rollback; see [Testing](../development/testing.md) for what is not yet verified |
| Remote-controller mode (run from Linux or macOS over SSH) | Supported by the layout, untested |
| Windows as an Ansible controller | Not possible (Ansible does not run natively on Windows) |
| Other distributions | Untested; the roles use apt and systemd |
| Hosting providers | Provider independent; provider steps such as snapshots, rescue mode and panel firewalls are done by hand |

Report problems on the [issue tracker](https://github.com/LuunaVR/Ansible-Secure-VPS/issues).
