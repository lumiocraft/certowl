# certowl

Check the TLS certificates of every host you own in one command, before a browser or a customer finds out they expired.

Point it at a list of hosts. It opens a TLS handshake to each one (no HTTP request, no page load), reads the certificate the server actually presents, and prints a table sorted worst-first:

**1. The problem: a list of hosts you own, and no idea which certificate is about to bite** (`hosts.txt`)

![hosts.txt with four hosts](docs/1-input.png)

**2. Run it**

![certowl checking four hosts: two healthy, one expired, one self-signed](docs/2-run.png)

**3. Use the result in cron or CI** (`--quiet` prints only problems, exit code 2 means act now, `--json` for scripts)

![certowl --quiet with exit code 2, and --json output](docs/3-result.png)

The screenshots are rendered from real runs (expired.badssl.com and self-signed.badssl.com are public test hosts with genuinely bad certificates).

`expired.badssl.com` is a genuine expired test certificate, `self-signed.badssl.com` presents a certificate browsers refuse, and the two healthy hosts are `nodejs.org` and `github.com`. Expiry days change daily, so your numbers will differ.

## Start here

1. Install it, or run it with `npx` and skip the install:

   ```sh
   npm install -g github:lumiocraft/certowl
   ```

2. Point it at a host:

   ```sh
   certowl github.com
   ```

3. It prints the certificate, its expiry countdown and a verdict. Add more hosts, `host:port` pairs or a `--file` list as you need them; [Usage](#usage) has the flags.

## Why

Certificate expiry is one of the few outages that is entirely predictable and still happens every year. The usual ways to catch it are a hosted monitor you have to pay for, or a shell loop around `openssl s_client` that nobody can read. This tool is the local, scriptable version: one command, a readable table, a machine-readable mode, and an exit code you can put in cron or CI.

What it reports:

- days until expiry, and the exact expiry date
- certificates that already expired, and how long ago
- chains a browser will reject: self-signed, missing intermediate, hostname mismatch, revoked
- hosts that do not answer at all (DNS failure, refused connection, timeout)

## Install

```sh
npm install -g github:lumiocraft/certowl
```

Or run it without installing:

```sh
npx github:lumiocraft/certowl github.com nodejs.org
```

Node 18 or newer. No dependencies. Installed straight from GitHub; it is not published on the npm registry.

## Usage

```sh
certowl example.com
certowl example.com:8443 internal.example.com
certowl https://example.com/some/page
certowl --file hosts.txt
```

Hosts can be bare names, `host:port`, or full URLs, and they can be mixed on one command line. Anything after the scheme is ignored, so a URL copied out of a browser just works. Lines starting with `#` in a host file are skipped.

### Options

| Option | Meaning |
| --- | --- |
| `-f, --file <path>` | read one host per line from a file |
| `--warn-days <n>` | warn when a certificate expires within n days (default 30) |
| `--fail-days <n>` | fail when a certificate expires within n days (default 7) |
| `--timeout <ms>` | per-host connect timeout (default 10000) |
| `-c, --concurrency <n>` | parallel handshakes (default 5) |
| `--json` | machine-readable output |
| `--no-color` | plain text, even on a terminal |
| `--quiet` | only print hosts that are not ok |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | every certificate is healthy |
| 1 | at least one certificate expires within `--warn-days` |
| 2 | a certificate is expired, within `--fail-days`, unreachable, or untrusted |
| 64 | bad usage |

## In cron or CI

```sh
# every morning at 08:00, mail yourself only when something is wrong
0 8 * * * certowl --file /etc/ssl-check/hosts.txt --quiet || \
  mail -s "TLS certificates need attention" you@example.com
```

A GitHub Actions job that fails the build when a certificate is within 14 days:

```yaml
name: certificate watch
on:
  schedule: [{ cron: '0 6 * * *' }]
  workflow_dispatch:
jobs:
  certs:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - run: npx github:lumiocraft/certowl --file hosts.txt --warn-days 14 --fail-days 7
```

## JSON output

`--json` gives the same facts in a shape a script can read:

```json
{
  "checkedAt": "2026-11-30T16:42:27.000Z",
  "thresholds": { "warnDays": 30, "failDays": 7 },
  "summary": { "ok": 2, "warning": 0, "critical": 2, "expired": 1, "error": 0 },
  "exitCode": 2,
  "hosts": [
    {
      "host": "wrong.host.badssl.com",
      "port": 443,
      "status": "critical",
      "daysRemaining": 28,
      "message": "certificate does not match this hostname",
      "subject": "*.badssl.com",
      "issuer": "Let's Encrypt",
      "validFrom": "2026-09-29T00:00:00.000Z",
      "validTo": "2026-12-28T00:00:00.000Z",
      "authorized": false,
      "authorizationError": "ERR_TLS_CERT_ALTNAME_INVALID",
      "protocol": "TLSv1.3",
      "cipher": "TLS_AES_256_GCM_SHA384",
      "altNames": ["*.badssl.com", "badssl.com"]
    }
  ]
}
```

## What it does and does not check

It checks what a client sees during a TLS handshake:

- the leaf certificate's subject, issuer, validity window and subject alternative names
- whether the chain verifies against Node's bundled root store
- the negotiated protocol version and cipher

It does not:

- fetch any page or follow redirects (a handshake is all it needs, which is why it is fast)
- check HSTS, redirects or mixed content
- perform OCSP or CRL lookups, so a revoked certificate is only caught if the handshake itself fails
- replace a full scanner like testssl.sh or sslscan, which test protocol versions, ciphers and known TLS vulnerabilities

It is the "is anything about to expire or already broken" check, not a security audit.

## Development

```sh
git clone https://github.com/lumiocraft/certowl
cd certowl
npm test
```

The tests run a real local TLS server with a certificate generated by `openssl` at test time, so the handshake path is exercised end to end without touching the network. The CLI tests spawn the child process asynchronously: a blocking spawn would freeze the event loop of the test process that is serving the certificate.

MIT licensed.

---

Made by Lumiocraft - https://github.com/lumiocraft
