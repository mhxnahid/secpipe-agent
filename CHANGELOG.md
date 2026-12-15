# Changelog

## Unreleased

- `scripts/release.sh --resume` also finishes a release stopped after its commit was
  pushed but before the tag (it tags the pushed `Release <version>` commit).

## 0.6.0 — 2026-12-15

- **`secpipe ui`**: terminal browser for `secpipe scan` results (Linux, macOS). Projects,
  findings and details side by side; `r` rescans, `/` filters, `s` sets a minimum
  severity, `y` copies the fix command, `i` / `I` ignore a finding or a package everywhere
  with a reason (written to `conf.d/90-ui-ignores.toml`). Adds ratatui (binary +0.3 MB).

- `secpipe update --check` on an unsigned release suggests the command with
  `--allow-unsigned`.
- `scripts/release.sh`: survives dropped connections while waiting for CI, `--resume`
  finishes a release whose tag is pushed, and checks the published signature.

## 0.5.1 — 2026-12-15

- **Signed releases.** `SHA256SUMS` is signed with minisign (`SHA256SUMS.minisig`, key in
  `minisign.pub`, built into the agent). `secpipe update` refuses releases without a valid
  signature; `--allow-unsigned` installs older, unsigned ones by hand (checksum only).
  `install.sh` checks the signature when `minisign` is installed.
- **Automatic agent updates** (opt-in): `secpipe setup auto-update` enables
  `secpipe-update.path`. When the secpipe server's reply names another agent version,
  `secpipe run` records it and `secpipe-update.service` (`secpipe update --auto`)
  installs it: signed releases only, rolled back if the new version doesn't run or rejects
  the host's config. Outcome in `/var/lib/secpipe/update-status.json` and `secpipe doctor`;
  failures are reported as `updates` finding `secpipe-update-failed:<version>`.
  `install.sh`: `SECPIPE_AUTO_UPDATE=1`.
- `secpipe update` keeps the newest verified packages in `/var/lib/secpipe/packages/` (for
  rollback), waits for a running apt instead of failing on its lock, and honours
  `SECPIPE_RELEASE_URL` (a mirror; signatures still checked).

- `scripts/release.sh` and `scripts/test-host.sh`: one command for a release (checks,
  version bump, build, host dry-runs, push, CI, tag, asset check). Development only; the
  package is unchanged.

## 0.5.0 — 2026-12-15

- New `secpipe scan [paths]`: scans application projects on a development machine or in CI.
  Linux and macOS, no root, sends nothing. Lists each project's packages (development
  dependencies included), reports `laravel-debug` / `app-key` / `public-secrets`, and, when
  Trivy is installed, `vulns` findings for packages with known vulnerabilities. `--details`,
  `--json`, `--no-vulns`, `--fail-on <severity>` (exit status 1). Settings in `[scan]`; without root
  the config is read from `~/.config/secpipe/config.toml`. Projects are identified by git
  remote + directory (`repo`, `subdir`).
- `secpipe enroll --kind workstation` (default without root and on macOS) registers a
  development machine with a secpipe server; no root needed, config and token live in
  `~/.config/secpipe/`. An enrolled machine's `secpipe scan` uploads its inventory and the
  server matches it (`POST /api/v1/scan`), so no local Trivy is needed; `--local` or
  `[scan] server = false` keeps a scan on the machine.
- `apps` inventory: reads `Cargo.lock` (type `cargo`, kind `rust`), `pnpm-lock.yaml`,
  `yarn.lock` and `bun.lock`; these files also mark a directory as a project. Discovery no
  longer descends into `target/`.
- Releases include a macOS (Apple silicon) binary, `secpipe_<version>_macos_arm64.tar.gz`
  with a `.sha256` file, for `secpipe scan`. Linux servers keep using the `.deb`.
- `secpipe run` and the host checks say so on non-Linux systems instead of reporting
  nonsense; host name and OS are detected on macOS.

## 0.4.1 — 2026-12-13

- New `secpipe update`: upgrades to the latest release (`--check` only looks, `--to
  <version>` installs a specific one). Verifies the `.deb` against the release's
  `SHA256SUMS` and keeps changed config files.

## 0.4.0 — 2026-12-13

- New check `apps` (daily): finds PHP/Laravel, Node and Python projects (`[checks.apps]`
  `paths`, plus discovery under `/var/www`, `/srv`, `/opt`, `/home`).
  - Package inventory from `composer.lock` / `installed.json`, `package-lock.json`,
    `poetry.lock`, `uv.lock`, `Pipfile.lock`, pinned `requirements*.txt` and virtualenvs,
    in the check's data section. A secpipe server matches it against vulnerability
    databases and reports `vulns` findings.
  - Findings: `laravel-debug`, `app-key`, `env-readable`, `public-secrets`,
    `storage-world-writable`.
- `secpipe configure`: options for the `apps` check.

## 0.3.0 — 2026-12-13

- Report to a secpipe server (central collector): `secpipe enroll --server … --token …`
  registers the host and stores a per-host token; each run posts the full report.
  Unreachable server → reports wait in `<state_dir>/outbox/` (`[server] outbox_max`).
- `install.sh`: `SECPIPE_SERVER` + `SECPIPE_ENROLL_TOKEN` (+ `SECPIPE_HOST`) install and
  enroll without questions, then start the first run.
- `secpipe configure`: "Central server" section (enroll, re-enroll, disconnect).
- `doctor` checks the server token (`/api/v1/whoami`) and the outbox; `test` sends a test
  report through the server. A Sentry DSN is no longer required when enrolled.

## 0.2.0 — 2026-12-13

- `secpipe configure`: interactive setup and editing — host, Sentry DSN and severity, S3
  endpoint/credentials, heartbeat, which checks run and their main options, security-only
  updates. Saves only changed values to `conf.d/80-configure.toml`; S3 secret to its own
  file (mode 600). Offers `doctor` and a test event afterwards.
- `install.sh`: one-line install from GitHub Releases; starts `secpipe configure` on fresh
  hosts with a terminal (`SECPIPE_CONFIGURE=0` to skip).
- Config: an empty string unsets an optional value from an earlier layer.

## 0.1.0 — 2026-12-13

First version.

- Checks: `updates`, `ssh`, `network`, `disk`, `processes`.
- Reporting: Sentry (envelope API), S3-compatible JSON reports, heartbeat URL (GET/POST).
- Config: TOML with `conf.d/` drop-ins and env overrides; strict key validation.
- `setup updates`: security-only unattended-upgrades (Debian, Ubuntu).
- Packaging: static musl binaries and `.deb` for amd64/arm64; systemd timers with
  128 MB / 50% CPU caps.
