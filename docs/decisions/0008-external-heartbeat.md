# 0008 External Heartbeat

## Decision

The server pushes a heartbeat outward. `vpsmon-heartbeat` runs every minute and requests an HTTPS URL kept in a root-only file. An external dead-man's-switch service alerts when the pings stop. The timer does nothing until the URL file exists.

## Context

No service is public, so classic "ping the website" monitoring has nothing to ping. SSH, Netdata and every dashboard are reachable only through the tunnel. Anything running on the server also cannot report that the whole server is down.

## Reasoning

- Pushing outward covers whole-server failure without opening any port.
- Prefer a push-model service that can also post to your uptime channel. A pull-model monitor is useful only for something it can reach, such as a public port or ping, which this baseline deliberately does not expose.
- Account creation at the external service cannot be automated; create the check by hand and place only the ping URL in the controller-side file (`monitoring_agent_heartbeat_url_file`).
- Choose the check's period and grace time so a normal reboot never alerts but real silence does. With a one-minute heartbeat, a period of 2 minutes plus a grace time of 3 minutes detects silence in about 5 minutes and still tolerates about four missed pings. A longer setting (5 plus 5) works but is slower.
- Measured behaviour of a planned outage test: with the timer stopped, one down alert arrived at the end of period plus grace after the last ping, and one up alert at the first ping after restart, with no duplicates and a reported downtime matching the real one. Discord shows times to the minute, so detection is confirmed to about a minute.
- Do such a test with an independent absolute-time timer armed beforehand to restore the heartbeat, so a lost session cannot leave it off.
- Install the URL by piping it to `install -m 0600` over standard input, never as a command-line argument.

## How to reverse

Delete `/etc/vpsmon/heartbeat.url` (the timer then does nothing) or set `monitoring_agent_components` without `heartbeat`, and delete the check at the external service.
