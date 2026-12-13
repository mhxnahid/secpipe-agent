# Changelog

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
