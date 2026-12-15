# secpipe

**Lightweight security monitoring for Debian and Ubuntu servers.**
secpipe checks your VMs every day for the problems that actually get Linux servers
compromised — and alerts you in Sentry when it finds one.

- **Tiny.** One 2.5 MB binary, ~20–30 MB of RAM for a few seconds a day. Runs fine on 1 GB VMs
  where ClamAV doesn't fit.
- **Quiet.** One alert per problem per server. Clean days send nothing.
- **Actionable.** Every alert says what's wrong and how to fix or silence it.
- **Read-only.** It looks; it doesn't change your system.

## What it catches

| Area | Examples |
|---|---|
| **Compromise signs** | cryptominers (by name or by connections to mining pools), programs running from deleted or in-memory files, executables in `/tmp` or `/dev/shm`, unknown binaries burning CPU — including inside Docker containers |
| **Exposure** | no firewall; **Docker ports that silently bypass ufw**; SSH root login with a password; password logins without fail2ban |
| **Patching** | automatic security updates off, broken, or stuck; security updates waiting; reboot pending for days; services still running pre-update code |
| **Apps** | Laravel debug mode on in production, `.env` readable by everyone or inside `public/`, world-writable `storage/`; package inventory of PHP, Node, Python and Rust projects so a secpipe server can flag **vulnerable dependencies** |
| **Health** | disks or inodes almost full |

Full list with fixes: [docs/CHECKS.md](docs/CHECKS.md).

## What it looks like

On the server:

```
$ sudo secpipe run --dry-run
[FINDINGS] updates    (1970 ms)
    warning Reboot pending for 3 days
[FINDINGS] ssh        (51 ms)
    error   Root can log in over SSH with a password
[FINDINGS] network    (575 ms)
    error   Docker exposes port(s) 8080 to the network, bypassing ufw
[   ok   ] disk       (0 ms)
[FINDINGS] processes  (5005 ms)
    warning 6 updated binaries still running old code
```

In Sentry, each of these becomes an issue tagged with the server name and
check, with the details and the fix in the message. Resolve it once fixed; it reopens if
the problem comes back.

## Requirements

- Debian 12/13 or Ubuntu 22.04/24.04, with systemd
- x86_64 or arm64, 1 GB RAM or more
- A [Sentry](https://sentry.io) project (SaaS or self-hosted, or any Sentry-compatible
  server) to receive alerts — optional but recommended; without one, results are kept on
  the server only

## Install

1. Download, verify and install (Debian/Ubuntu, amd64 or arm64). This also schedules the
   daily and weekly checks:

   ```bash
   curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh | sudo sh
   ```

2. On a fresh server the installer then starts the **interactive setup**. Pick what you
   want with the arrow keys and Space:

   - **Sentry alerts**: your project's DSN (*Settings → Projects → your project → Client
     Keys (DSN)*) and the lowest severity to send
   - **S3 reports** (optional): endpoint, bucket, access key and secret
   - **Heartbeat** (optional): a URL pinged after every run
   - **Checks**: tick the ones to run and adjust their options
   - **Security updates**: turn on automatic security-only updates

   At the end it checks connectivity and can send a test alert to Sentry. Change anything
   later with:

   ```bash
   sudo secpipe configure
   ```

Upgrade with `sudo secpipe update` (0.4.1+; older versions: run the install command
again). Your settings are kept. Pin a version with `| sudo SECPIPE_VERSION=0.3.0 sh`, or skip the interactive part with `SECPIPE_CONFIGURE=0`
(e.g. in cloud-init). Prefer to read what you run? [install.sh](install.sh) is short;
manual and file-based setup is in [docs/INSTALL.md](docs/INSTALL.md).

That's it. Detailed walkthrough, including S3 reports and many servers:
[docs/INSTALL.md](docs/INSTALL.md).

**Many servers or customers?** If you run a secpipe server (central collector), enroll
instead; nothing to answer, no Sentry or S3 credentials on the host:

```bash
curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh \
  | sudo SECPIPE_SERVER=https://secpipe.example.com SECPIPE_ENROLL_TOKEN=spe_… sh
```

The server's admin UI shows this command, token included. Reports wait in a local outbox
if the server is unreachable.

Automatic *security-only* updates are the single most useful thing for an unattended
server. If you skipped them in the setup, turn them on with:

```bash
sudo secpipe setup updates
```

## Everyday use

| Command | What it does |
|---|---|
| `sudo secpipe run --dry-run` | run all checks now and show results, send nothing |
| `sudo secpipe run` | run all checks now and send alerts |
| `sudo secpipe check network` | run one check (`secpipe checks` lists them) |
| `sudo secpipe doctor` | check config, connectivity and schedule |
| `sudo secpipe configure` | change settings interactively (server, Sentry, S3, checks, …) |
| `sudo secpipe enroll --server URL --token spe_…` | register with a secpipe server |
| `sudo secpipe config` | show the active settings (secrets hidden) |
| `sudo secpipe update` | upgrade to the latest release (`--check` only looks, `--to 0.4.0` pins) |

Checks run automatically every day around 07:00 and on Sundays around 01:00 (with a
random delay so a fleet doesn't run all at once). Results of the last run are also saved
in `/var/lib/secpipe/`.

## On a development machine

`secpipe scan` checks the projects in a checkout before they reach a server: vulnerable
dependencies (PHP, Node, Python, Rust lock files) and risky Laravel settings. It runs on
Linux and macOS without root. On its own it uses a local [Trivy](https://trivy.dev) and
sends nothing anywhere. Enrolled with a secpipe server (`secpipe enroll --kind workstation
--server … --token …`), the server does the matching and shows the machine's projects
next to your servers; `--local` keeps a run on the machine.

```
$ secpipe scan ~/projects
/home/me/projects/shop  (github.com/acme/shop · laravel, php, node · 412 packages)
    error   guzzlehttp/guzzle 7.4.0: 2 vulnerabilities (worst: high)
/home/me/projects/api  (github.com/acme/api · rust · 150 packages)
    ok
```

`--details` shows the advisories and the fix, `--fail-on error` makes it usable as a git
hook or CI step, `--json` gives the full result. `secpipe ui` browses the result in the
terminal: projects, findings and details side by side, `r` rescans, `/` filters, `y` copies
the fix command, `i` ignores a finding (with a reason, written to your config). Settings (default directories, ignores)
go in `~/.config/secpipe/config.toml` under `[scan]`; see
[docs/CHECKS.md](docs/CHECKS.md#secpipe-scan-development-machines-ci). On macOS
(Apple silicon) take `secpipe_<version>_macos_arm64.tar.gz` from the
[latest release](https://github.com/mhxnahid/secpipe-agent/releases/latest) and put the
`secpipe` binary on your `PATH`, or build from source with `cargo install --path .`.

## Silencing something that's intended

Every alert names a setting to silence it. Put exceptions in a file per server, with a
comment saying why:

```toml
# /etc/secpipe/conf.d/50-host.toml
[host]
name = "web-01"                # how this server appears in alerts

[checks.network]
ignore_ports = [8443]          # admin panel, intentionally public behind its own auth

[checks.processes]
allow_exe = ["/opt/myapp/*"]   # our app legitimately uses lots of CPU
```

All settings: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## What it sends, and what it changes

- **Changes:** nothing during checks. Only commands you run yourself change the host:
  `secpipe setup updates` writes apt configuration, `secpipe update` installs a new
  secpipe package (signed releases only). secpipe never updates itself unless you turn
  that on with `secpipe setup auto-update`; then it installs the version your secpipe
  server asks for, verified the same way, and rolls back if the new version fails its check.
- **Sends to Sentry:** for each finding — server name, OS and kernel version,
  and the finding text. Process findings include the process's command line, which can
  contain arguments your applications pass. Use `allow_exe` or `min_severity` if that's a
  concern.
- **Sends to S3 (only if you enable it):** the full report of each run, including listening
  ports, public IPs, and the `apps` inventory (project paths and their package names and
  versions; never `.env` contents).
- **Sends to a secpipe server (only if you enroll):** the same full report, plus the
  machine id and hostname at enrollment. An enrolled workstation's `secpipe scan` sends
  project paths, git remotes (without credentials), package names and versions.
- **Limits:** runs at the lowest CPU and disk priority, capped at 128 MB RAM and half a CPU
  core by systemd.

## FAQ

**Does it replace an antivirus?**
No. It doesn't scan files against signature databases. It watches for the behaviour and
misconfigurations behind most real Linux server compromises, at a fraction of the cost.
On larger servers you can run it alongside ClamAV.

**Does it work with Docker?**
Yes. It looks inside containers for miners and suspicious processes, and it specifically
detects Docker-published ports that your ufw rules don't actually block.

**Can I use it without Sentry?**
Yes. Run `secpipe run --dry-run`, read `/var/lib/secpipe/last-daily.json`, or send reports
to S3-compatible storage. Alerts are what make it hands-off, though.

**What about many servers?**
Put shared settings (DSN) in one file and copy it to every server with whatever you use
already — SSH, cloud-init, configuration management. See
[docs/OPERATIONS.md](docs/OPERATIONS.md).

**How do I remove it?**
`sudo apt-get remove secpipe` (keeps your config) or `sudo apt-get purge secpipe`.

## Documentation

| | |
|---|---|
| [Install guide](docs/INSTALL.md) | step-by-step setup, upgrade, uninstall, troubleshooting |
| [Configuration](docs/CONFIGURATION.md) | every setting explained |
| [Checks & alerts](docs/CHECKS.md) | every alert: what it means, how to verify, fix, or silence it |
| [Operations](docs/OPERATIONS.md) | Sentry and S3 setup, many servers, triage |

## Contributing

Bug reports, false positives and pull requests are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) and [DEVELOPMENT.md](DEVELOPMENT.md).
Security issues: [SECURITY.md](SECURITY.md).

## License

Copyright (C) 2026 mxnwire

secpipe is free software: you can redistribute it and/or modify it under the terms of the
GNU Affero General Public License, version 3, as published by the Free Software Foundation.
It is distributed WITHOUT ANY WARRANTY. See [LICENSE](LICENSE).
