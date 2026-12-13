# Changelog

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
