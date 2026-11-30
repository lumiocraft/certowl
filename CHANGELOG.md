# Changelog

## 0.1.0

First release.

- Check any number of hosts for certificate expiry, expired certificates, untrusted chains (self-signed, missing intermediate, hostname mismatch) and unreachable hosts.
- Accepts bare hostnames, `host:port`, full URLs, IPv4 and IPv6 targets.
- `--warn-days` and `--fail-days` thresholds with exit codes 0/1/2 for cron and CI.
- `--json` output with dates, issuer, protocol, cipher and the raw chain error.
- `--quiet` prints only hosts that need attention; `--file` reads a host list.
- One retry on transient socket errors so a flaky server is not reported as down.
