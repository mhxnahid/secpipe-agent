# Manual setup

Step-by-step install of the `secpipe` agent on one Debian or Ubuntu VM, from nothing to
verified reporting. For many hosts, follow this once to understand it, then see
[OPERATIONS.md](OPERATIONS.md#fleet-rollout).

## 0. Requirements

| Requirement | Detail |
|---|---|
| OS | Debian 12/13, Ubuntu 22.04/24.04 |
| CPU | x86_64 (`amd64`) or aarch64 (`arm64`) |
| RAM | 1 GB minimum. The agent peaks around 20–30 MB; systemd caps it at 128 MB |
| Init | systemd |
| Access | root, or a user with `sudo` |
| Network | outbound HTTPS to the Sentry host and, if S3 reporting is on, to the S3 endpoint |
| Clock | synchronised (NTP). S3 signatures are rejected if the clock is off by more than ~15 minutes |

Check the architecture:

```bash
dpkg --print-architecture      # amd64 or arm64
```

## 1. Get the package

**Quick way:** steps 1 and 2 in one command. It downloads the `.deb` for this machine's
architecture, checks it against `SHA256SUMS`, and installs it with `apt-get`:

```bash
curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh | sudo sh
# pin a version:
curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh | sudo SECPIPE_VERSION=0.3.0 sh
```

When run from a terminal on a host that isn't configured yet, it then starts the interactive
setup, `secpipe configure`, which covers steps 3–5 (see below); continue at
[step 6](#6-verify). Without a terminal (cloud-init, CI) or with `SECPIPE_CONFIGURE=0` it
only installs; continue at [step 3](#3-point-it-at-sentry). The script is
[install.sh](../install.sh).

**With a secpipe server:** add the server URL and an enroll token (from the server's admin
UI) and the installer enrolls the host instead of asking questions; skip to
[step 5](#5-optional-security-only-automatic-updates):

```bash
curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh \
  | sudo SECPIPE_SERVER=https://secpipe.example.com SECPIPE_ENROLL_TOKEN=spe_… SECPIPE_HOST=web-01 sh
```

On an existing install: `sudo secpipe enroll --server https://secpipe.example.com --token spe_…`.

**Manual way:** latest release, straight onto the VM:

```bash
ARCH=$(dpkg --print-architecture)
BASE=https://github.com/mhxnahid/secpipe-agent/releases/latest/download
curl -fsSL -O "$BASE/secpipe_${ARCH}.deb" -O "$BASE/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS     # → secpipe_amd64.deb: OK
```

A specific version (pin this in automation so upgrades are deliberate):

```bash
VER=0.3.0
BASE=https://github.com/mhxnahid/secpipe-agent/releases/download/v$VER
curl -fsSL -O "$BASE/secpipe_${VER}_${ARCH}.deb" -O "$BASE/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
```

Each release has both names (`secpipe_<arch>.deb` and `secpipe_<version>_<arch>.deb`) and
one `SHA256SUMS` covering them. Don't install if the checksum line doesn't say `OK`.

From 0.5.1 on, `SHA256SUMS` is signed. Check the signature (the key is also in
`minisign.pub` in the repository and on each release); `install.sh` does this itself when
`minisign` is installed:

```bash
sudo apt-get install minisign
curl -fsSL -O "$BASE/SHA256SUMS.minisig"
minisign -Vm SHA256SUMS -P RWT+jGCW1X83zSHJezHUTJjiFIicahod9BRWAOCS1UX2ADlbCAhA8Aj0
```

No internet on the VM? Download on another machine and `scp` the files over. To build the
packages yourself, see [DEVELOPMENT.md](../DEVELOPMENT.md#quick-start).

## 2. Install

```bash
sudo apt-get install "./secpipe_${ARCH}.deb"      # or ./secpipe_<version>_<arch>.deb
```

What the package does:

| Path | Purpose |
|---|---|
| `/usr/bin/secpipe` | static binary, no runtime dependencies |
| `/etc/secpipe/config.toml` | main config (conffile, kept on upgrade, mode 0640) |
| `/etc/secpipe/conf.d/` | drop-in overrides, merged in name order |
| `/lib/systemd/system/secpipe-{daily,weekly}.{service,timer}` | schedule + resource caps |
| `/usr/share/doc/secpipe/` | these docs + `config.example.toml` |
| `/var/lib/secpipe/last-<schedule>.json` | last report (created on first run) |

The postinst **enables and starts both timers immediately**. Until a DSN is set, runs
complete but report nowhere (findings are still saved locally).

## 3. Point it at Sentry

**Interactive:** `sudo secpipe configure` asks for everything in steps 3–5: host name,
Sentry DSN, S3 storage and credentials, heartbeat URL, which checks run and their main
options, and security-only automatic updates. Re-run it any time to change settings. It
saves only what you changed, to `/etc/secpipe/conf.d/80-configure.toml` (the S3 secret goes
to `/etc/secpipe/s3.secret`, mode 600), then offers to run `doctor` and `test`.

**Files** (for automation and fleets, or if you prefer editing): the rest of steps 3–5.

Get the DSN from Sentry: *Settings → Projects → your project → Client Keys (DSN)*. One
project for all hosts works well; see [OPERATIONS.md](OPERATIONS.md#sentry).

Put fleet-wide settings in a drop-in rather than editing `config.toml`:

```bash
sudo tee /etc/secpipe/conf.d/10-fleet.toml >/dev/null <<'EOF'
[sentry]
dsn = "https://<public-key>@o0.ingest.sentry.io/<project-id>"
EOF
sudo chmod 640 /etc/secpipe/conf.d/10-fleet.toml
```

Optional per-host settings (name shown in Sentry, profile, exceptions):

```bash
sudo tee /etc/secpipe/conf.d/50-host.toml >/dev/null <<'EOF'
[host]
name = "web-01"                # default: system hostname

[checks.network]
ignore_ports = [3000, 9000]    # ports intentionally reachable (e.g. behind a reverse proxy)
EOF
sudo chmod 640 /etc/secpipe/conf.d/50-host.toml
```

All options: [CONFIGURATION.md](CONFIGURATION.md).

## 4. (Optional) S3 reports

Every run can upload its full JSON report to any S3-compatible store (AWS S3, MinIO,
self-hosted, …). One-time bucket and credential setup is in
[OPERATIONS.md](OPERATIONS.md#s3-bucket-and-agent-credential). On the VM:

```bash
sudo install -m 600 /dev/null /etc/secpipe/s3.secret
sudo sh -c 'printf "%s" "<SECRET-KEY>" > /etc/secpipe/s3.secret'
sudo tee /etc/secpipe/conf.d/20-s3.toml >/dev/null <<'EOF'
[s3]
enabled = true
endpoint = "https://s3.example.com"
bucket = "secpipe"
access_key = "<ACCESS-KEY>"
secret_key_file = "/etc/secpipe/s3.secret"
EOF
sudo chmod 640 /etc/secpipe/conf.d/20-s3.toml
```

## 5. (Optional) Security-only automatic updates

```bash
sudo secpipe setup updates                      # no automatic reboot
sudo secpipe setup updates --auto-reboot 04:00  # reboot at 04:00 when an update needs it
```

This writes `/etc/apt/apt.conf.d/20auto-upgrades` and
`/etc/apt/apt.conf.d/52secpipe-unattended-upgrades` (security origins only), installs
`unattended-upgrades` if missing, and enables the apt timers. It prints the allowed origins
at the end — they
must all be `*-security`.

Skip this step if the host's updates are managed by other tooling; the `updates` check
still monitors them.

## 6. Verify

```bash
sudo secpipe config          # effective config, secrets masked
sudo secpipe doctor          # every line should be [ ok ]
sudo secpipe test            # one "secpipe test event" in Sentry (+ S3 test object)
sudo secpipe run daily --dry-run   # see findings without sending
sudo systemctl start secpipe-daily.service && journalctl -u secpipe-daily -n 30 --no-pager
```

Expected `doctor` output:

```
[ ok ] running as root: yes
[ ok ] os: Ubuntu 24.04.5 LTS (ubuntu 24.04)
[ ok ] host name: web-01
[ ok ] profile: lite
[ ok ] sentry: https://o0.ingest.sentry.io reachable (http 405), project 123
[ ok ] s3: https://s3.example.com wrote secpipe/reports/web-01/doctor.txt
[ ok ] secpipe-daily.timer: active
[ ok ] secpipe-weekly.timer: active
```

Then read the first findings in Sentry and act on or silence each one
([CHECKS.md](CHECKS.md) lists every finding with how to verify, fix, or allowlist it).

## Upgrade

From 0.4.1:

```bash
sudo secpipe update             # latest release
secpipe update --check          # only show whether there is one
sudo secpipe update --to 0.5.1  # a specific version (also downgrades)
```

It downloads `SHA256SUMS` and its signature `SHA256SUMS.minisig` from the GitHub release,
checks the signature against the release key built into secpipe (`minisign.pub` in the
repository), then checks `secpipe_<version>_<arch>.deb` against `SHA256SUMS` and installs
it with apt. Releases from 0.5.1 on are signed; older ones are refused unless you add
`--allow-unsigned` (checksum only). Verified packages are kept in
`/var/lib/secpipe/packages/` (the newest few) so an automatic update can roll back.

`SECPIPE_RELEASE_URL` points `secpipe update` at a mirror with the same layout
(`latest/download/<file>`, `download/v<version>/<file>`); signatures are still checked.

With a secpipe server, the agent can also update itself to the version the server asks
for: see [OPERATIONS.md](OPERATIONS.md#automatic-agent-updates).

Older versions (or no `secpipe` yet): re-run the install command, or download the new
`.deb` as in step 1 and `sudo apt-get install ./secpipe_<arch>.deb`:

```bash
curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh | sudo sh
```

Your `config.toml` and `conf.d/` are kept. If `config.toml` was edited and the new
package ships a different default, `secpipe update` keeps your version without asking
(the install command asks; answer `N`). Compare with
`/usr/share/doc/secpipe/config.example.toml`.

## Uninstall

```bash
sudo apt-get remove secpipe     # stops/disables timers, keeps /etc/secpipe
sudo apt-get purge secpipe      # also deletes /etc/secpipe and /var/lib/secpipe
```

`secpipe setup updates` files are not removed; delete
`/etc/apt/apt.conf.d/52secpipe-unattended-upgrades` manually if you want the distro
defaults back.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `doctor`: sentry FAIL / timeout | No outbound HTTPS to the Sentry host. Test: `curl -sI https://<sentry-host>/` |
| `test`: sentry http 401/403 | Wrong DSN key, key disabled, or project deleted. Copy the DSN again |
| `test`: sentry http 429 | Sentry rate limit / quota reached for the project |
| `s3` http 403 `RequestTimeTooSkewed` | Clock off. `timedatectl` → enable NTP |
| `s3` http 403 `AccessDenied` | Key lacks `s3:PutObject` on `secpipe/reports/*` — check the bucket policy |
| `error: invalid configuration … unknown field` | Typo in a TOML key. The message names the key; see [CONFIGURATION.md](CONFIGURATION.md) |
| `another secpipe run is in progress` | A run holds `/run/secpipe.lock`. Wait, or check `systemctl status secpipe-weekly` |
| Check shows `skipped` | Message says why (not root, tool absent, not apt-based) |
| Timers not listed in `systemctl list-timers` | `sudo systemctl enable --now secpipe-daily.timer secpipe-weekly.timer` |
| Unit killed (OOM) | Raise with a drop-in: `systemctl edit secpipe-daily.service` → `[Service]` `MemoryMax=256M` |
