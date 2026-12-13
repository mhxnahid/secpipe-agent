# Changelog

## 0.1.0 — unreleased

First version.

- Checks: `updates`, `ssh`, `network`, `disk`, `processes`.
- Reporting: GlitchTip/Sentry (store API), S3-compatible JSON reports, heartbeat URL.
- Config: TOML with `conf.d/` drop-ins and env overrides; strict key validation.
- `setup updates`: security-only unattended-upgrades (Debian, Ubuntu, Proxmox ZFS pin).
- Packaging: static musl binaries and `.deb` for amd64/arm64; systemd timers with
  128 MB / 50% CPU caps.
