# Changelog

## 0.1.0 — 2026-12-13

First version.

- Checks: `updates`, `ssh`, `network`, `disk`, `processes`.
- Reporting: Sentry (envelope API), S3-compatible JSON reports, heartbeat URL (GET/POST).
- Config: TOML with `conf.d/` drop-ins and env overrides; strict key validation.
- `setup updates`: security-only unattended-upgrades (Debian, Ubuntu).
- Packaging: static musl binaries and `.deb` for amd64/arm64; systemd timers with
  128 MB / 50% CPU caps.
