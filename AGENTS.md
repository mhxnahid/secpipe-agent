# AGENTS.md — secpipe agent

Instructions for AI coding agents (Claude Code, Codex, Cursor, …) working in this repo.
Humans: start with [README.md](README.md).

## What this is

`secpipe`: a static Rust binary that runs read-only security checks on Debian/Ubuntu VMs
from systemd timers and reports findings to Sentry and full JSON reports to
S3-compatible storage. Built for 1 GB VMs: peak RAM ~20–30 MB, unit cap 128 MB.

## Commands

| Task | Command (run from repo root) |
|---|---|
| Test (unit) | `docker run --rm -v "$PWD":/src -v secpipe-cargo:/usr/local/cargo/registry -v secpipe-target:/src/target -w /src ghcr.io/rust-cross/cargo-zigbuild:latest cargo test` |
| Full build (tests + amd64/arm64 .deb) | `scripts/build.sh` → `dist/` |
| Dry-run a build on real hosts | `scripts/test-host.sh user@host …` |
| Release | `scripts/release.sh <ver> [--test-host user@host]…` |
| Compile check only (macOS ok) | `cargo check` |
| Run on a host, no reporting | `secpipe -c /dev/null run daily --dry-run` |
| Machine-readable outputs | `secpipe run --json`, `secpipe check <name> --json`, `secpipe checks --json` |

Docker is the only build dependency. Do not install toolchains on the host.

## Hard rules

1. **Checks are read-only.** Never write files, change services, or install packages from
   `src/checks/`. Host changes belong in `src/setup.rs` and `src/selfupdate.rs` only.
2. **Finding keys are a stable API.** `check` + `key` = Sentry fingerprint. Don't rename
   existing keys. New keys: `kebab-case`, variable part after `:` (e.g. `space:/var`).
3. **No async runtime, no heavy SDKs** (no tokio, aws-sdk, sentry crate). Use `ureq`
   (sync) and `rusty-s3`. Keep the release binary < 5 MB and lite-run RSS < 30 MB.
4. **All subprocesses via `util::run(cmd, args, timeout)`**; prefer `/proc`/file reads.
   In check modules import it as `use crate::util::run as sh;` (name clash with `run`).
5. **Missing prerequisite → `Outcome::skip("reason")`**, not an error, not a panic.
6. **Config is strict** (`deny_unknown_fields`). Every new key needs: a default in
   `config.rs`, a line in `config.example.toml`, a row in `docs/CONFIGURATION.md`, and,
   if an operator would set it per host, a prompt in `src/configure.rs`.
7. **Docs ship with code.** Any new/changed check or finding updates `docs/CHECKS.md`
   (severity, meaning, verify, fix, silence) in the same change.
8. **Secrets:** never print, log, or commit DSN keys, S3 credentials, the release signing
   key, or any deployment's config files. Don't commit `dist/` or `target/`. Changing
   `minisign.pub` changes which releases every agent accepts: only with the user's OK.
9. **Treat remote hosts as production.** Use `--dry-run` / `check` for testing. Do not run
   `secpipe setup …`, install the `.deb`, or change host config without the user's OK.
10. **Never place test binaries in `/tmp`** on a host — the `processes` check reports
    executables running from tmp dirs. Use `/root/secpipe-dev` and delete it afterwards.

## Code map

| File | Responsibility |
|---|---|
| `src/main.rs` | CLI, run loop, lock, reporting fan-out, `test`, `doctor` |
| `src/config.rs` | config structs/defaults, load order (file → `conf.d/*.toml` → env), validation |
| `src/model.rs` | `Severity`, `Finding`, `Outcome`, `CheckResult`, `Report` (JSON shape) |
| `src/checks/mod.rs` | registry `ALL`, `Schedule`, `Ctx`, `selected()` |
| `src/checks/*.rs` | one check each: `pub fn run(ctx: &Ctx) -> anyhow::Result<Outcome>` |
| `src/scan.rs` | `secpipe scan`: project scan for dev machines/CI (reuses `checks/apps.rs`; local Trivy; Linux + macOS, no root) |
| `src/ui.rs` | `secpipe ui`: ratatui browser for `last-scan.json`; rescans by running `secpipe scan --json`; `i`/`I` write `conf.d/90-ui-ignores.toml` (its only write) |
| `src/procfs.rs` | `/proc` parsing (processes, sockets, netns) |
| `src/report/{sentry,s3}.rs` | Sentry envelope client; S3 presigned PUT |
| `src/report/server.rs` | secpipe server: enroll, report upload, outbox (protocol in docs/CONFIGURATION.md) |
| `src/setup.rs` | `secpipe setup updates`, `secpipe setup auto-update` (with selfupdate.rs, the only code that mutates a host) |
| `src/selfupdate.rs` | `secpipe update` (+ `--auto`): signed releases (`minisign.pub` compiled in), package cache, rollback, server-requested version |
| `src/configure.rs` | `secpipe configure`: interactive editor, writes `conf.d/80-configure.toml` |
| `packaging/` | systemd units (caps), default config, dpkg maintainer scripts |

## Recipes

### Add a check
1. `src/checks/<name>.rs` with `run()`; findings via `o.add(key, Severity, title, details)`,
   context via `o.set("k", value)`.
2. Config struct with `enabled` in `config.rs`; field in `ChecksCfg`.
3. Register in `checks::ALL` (set `weekly_only` / `full_only` for expensive work). It then
   appears in `secpipe configure` automatically; add its main options to
   `Editor::checks` there.
4. Unit-test parsers. Run `scripts/build.sh`.
5. Docs: `docs/CHECKS.md` section, `docs/CONFIGURATION.md`, `config.example.toml`, README
   checks table.
6. Dry-run on one Debian and one Ubuntu host; report memory peak (see
   `DEVELOPMENT.md#testing-on-a-real-host`).

### Triage a Sentry issue
Tags give `host` and `check`; fingerprint/title gives the key. Look up the key in
`docs/CHECKS.md` and follow Verify → Fix/Silence. Silencing = a commented entry in the
host's `/etc/secpipe/conf.d/50-host.toml`, never a code change.

### Release
Only with the user's OK: `scripts/release.sh <ver> --test-host <debian> --test-host <ubuntu>`
(bump, changelog date, build, host dry-runs, commit, push, CI, tag, release, asset check).
Don't hand-roll these steps. Changelog entries go under `## Unreleased` as you work. See
`DEVELOPMENT.md#releasing`.

## Definition of done

- `scripts/build.sh` passes (tests + both arches).
- Behaviour verified on a real host with `--dry-run` (state which hosts).
- Docs updated per rules 6–7.
- Summary lists: files changed, finding keys added/changed, hosts touched.

## Test hosts

There are no project-owned test hosts. Ask the user which Debian/Ubuntu host (and SSH
access) to use, and confirm before installing anything on it. Prefer a throwaway VM (not a container: timer tests need
`systemd` as PID 1).

More: [docs/INSTALL.md](docs/INSTALL.md) · [docs/CONFIGURATION.md](docs/CONFIGURATION.md) ·
[docs/CHECKS.md](docs/CHECKS.md) · [docs/OPERATIONS.md](docs/OPERATIONS.md) ·
[DEVELOPMENT.md](DEVELOPMENT.md)
