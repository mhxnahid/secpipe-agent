# Developing secpipe

Everything you need to build, change, test and release secpipe. User documentation is in
[README.md](README.md) and [docs/](docs/). AI coding agents: also read [AGENTS.md](AGENTS.md).

## Quick start

The only requirement is **Docker**. Builds run in `ghcr.io/rust-cross/cargo-zigbuild`,
which cross-compiles static binaries for both architectures from any host (Linux, macOS,
Windows/WSL).

```bash
git clone https://github.com/mhxnahid/secpipe-agent.git && cd secpipe-agent
scripts/build.sh          # unit tests + amd64/arm64 static binaries + .deb packages
ls dist/                  # secpipe_<ver>_amd64.deb  secpipe_<ver>_arm64.deb  SHA256SUMS-<ver>
```

Faster loop while coding:

```bash
docker run --rm -v "$PWD":/src -v secpipe-cargo:/usr/local/cargo/registry \
  -v secpipe-target:/src/target -w /src ghcr.io/rust-cross/cargo-zigbuild:latest \
  cargo test
```

With a local Rust toolchain (1.89+) `cargo check`, `cargo test` and `cargo run -- checks`
also work natively, including on macOS — but the checks themselves need Linux to do
anything meaningful.

Cargo registry and build output are cached in the Docker volumes `secpipe-cargo` and
`secpipe-target`; delete them to start clean.

## Project layout

```
src/
  main.rs            CLI (clap), run loop, lock, reporting fan-out, `test`, `doctor`
  config.rs          config structs + defaults, TOML load/merge, env overrides, validation
  model.rs           Severity, Finding, Outcome (check return value), CheckResult, Report
  util.rs            run() with timeout, which(), os/kernel info, version_cmp, truncate
  procfs.rs          minimal /proc readers: processes, CPU ticks, sockets, network namespaces
  setup.rs           `secpipe setup updates`, `secpipe update` — the only code that changes a host
  report/
    mod.rs           shared HTTP client (ureq + rustls/ring), heartbeat
    sentry.rs        DSN parsing, Sentry store-API client
    s3.rs            presigned PUTs via rusty-s3
  checks/
    mod.rs           check registry (ALL), Schedule, Ctx, selection by schedule/profile
    updates.rs ssh.rs network.rs disk.rs processes.rs
packaging/           systemd units, default config.toml, dpkg maintainer scripts
scripts/build.sh     Docker cross-build → dist/*.deb
deploy/              server-side artefacts (least-privilege S3 policy)
docs/                user documentation (shipped in the .deb under /usr/share/doc/secpipe)
config.example.toml  every config key with its default (must parse — see Testing)
```

## Design rules

- **Small and synchronous.** No async runtime, no heavy SDKs (no tokio, aws-sdk, sentry
  crate). HTTP is `ureq`, S3 signing is `rusty-s3`. Targets: release binary < 5 MB, peak
  RSS < 30 MB in `lite`; the systemd unit caps at 128 MB.
- **Checks are read-only.** A check never writes files, changes services or installs
  packages. Host changes live only in `setup` subcommands that a human runs explicitly.
- **Checks don't fail the run.** Return `Outcome::skip(reason)` when a prerequisite is
  missing; return `Err` only for unexpected failures (reported as `status: error`).
- **Subprocesses** only via `util::run(cmd, args, timeout)` — always a timeout, `LC_ALL=C`,
  stdin closed. Prefer reading `/proc` and files over spawning processes.
- **Finding keys are a public API.** `check` + `key` form the Sentry fingerprint; renaming
  a key creates new issues and orphans old ones for every user. Variable parts go after a
  `:` (e.g. `space:/var`). Keys are `kebab-case`.
- **Severity:** `fatal` = active compromise indicator; `error` = exploitable now or strong
  compromise indicator; `warning` = weakens security or needs attention; `info` = context
  (not sent by default).
- **Strict config.** Every struct uses `#[serde(deny_unknown_fields, default)]`; every key
  has a default, mirrored in `config.example.toml` and `docs/CONFIGURATION.md`.
- **No false-positive-prone defaults.** If a heuristic fires on stock Debian/Ubuntu, fix the
  heuristic, don't document an allowlist entry.
- Targets: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (fully static).

## Adding a check

1. Create `src/checks/<name>.rs`:

   ```rust
   use super::Ctx;
   use crate::model::{Outcome, Severity::*};
   use crate::util::run as sh;   // `run` would clash with this module's own fn run

   pub fn run(ctx: &Ctx) -> anyhow::Result<Outcome> {
       let cfg = &ctx.cfg.checks.example;
       let mut o = Outcome::default();
       if crate::util::which("sometool").is_none() {
           return Ok(Outcome::skip("sometool not installed"));
       }
       // … inspect the system …
       o.set("something", 42);                                   // context for the JSON report
       o.add("bad-thing", Warning, "Short title", "Details + how to fix");
       Ok(o)
   }
   ```

2. Add a config struct (with `enabled: bool` and a `Default` impl) in `config.rs` and a
   field in `ChecksCfg`.
3. Register it in `checks::ALL` with `name`, `about`, `run`, `enabled`, and `weekly_only` /
   `full_only` for expensive work.
4. Unit-test parsing as pure functions under `#[cfg(test)]`.
5. Document it for users:
   - `docs/CHECKS.md` — a section listing every key: severity, meaning, verify, fix, silence
   - `docs/CONFIGURATION.md` and `config.example.toml` — every new key
   - `README.md` "What it catches" — if it's user-visible
   - `CHANGELOG.md`
6. Build and dry-run on a real Debian and a real Ubuntu host (next section).

## Testing on a real host

Use a throwaway VM with systemd (containers don't run timers). Never put the test binary
in `/tmp` — the `processes` check reports executables running from tmp directories.

```bash
ar p dist/secpipe_<ver>_amd64.deb data.tar.xz | tar -xJO ./usr/bin/secpipe > secpipe-dev
chmod +x secpipe-dev && scp secpipe-dev root@testvm:/root/

ssh root@testvm '/root/secpipe-dev -c /dev/null run --dry-run'          # human output
ssh root@testvm '/root/secpipe-dev -c /dev/null check network --json'   # one check, with data

# resource use under the production limits (prints "Memory peak" and "CPU time consumed")
ssh root@testvm 'systemd-run --wait --collect -p MemoryMax=128M -p CPUQuota=50% \
  /root/secpipe-dev -c /dev/null run --dry-run --json >/dev/null'

ssh root@testvm 'rm /root/secpipe-dev'
```

`-c /dev/null` means built-in defaults and no DSN, so nothing is sent anywhere.

Before sending a PR, also check that the example config is still valid:

```bash
cargo run -q -- -c config.example.toml config >/dev/null && echo ok
```

To test the full package (install, timers, maintainer scripts):

```bash
apt-get install ./secpipe_<ver>_amd64.deb
systemctl list-timers 'secpipe-*'
secpipe doctor
apt-get purge secpipe      # should leave nothing behind
```

## Testing `secpipe configure`

It's interactive and refuses to run without a terminal. Try it in a throwaway container:

```bash
docker run --rm -it -v "$PWD/dist":/dist:ro debian:13 \
  sh -c 'apt-get install -y -qq /dist/secpipe_*_amd64.deb >/dev/null && secpipe configure; cat /etc/secpipe/conf.d/80-configure.toml'
```

The file-diff logic (`diff`, empty-string unsets) is unit-tested in `src/configure.rs`.

## Releasing

Releases are built and published by GitHub Actions (`.github/workflows/build.yml`).
Every push and pull request runs the same build: unit tests, both static binaries, both
`.deb`s, a smoke test and an install/purge test on an Ubuntu runner. The packages are
attached to the run as the `secpipe-debs` artifact.

Add entries under `## Unreleased` in `CHANGELOG.md` as you go. Then:

```bash
scripts/release.sh 0.5.1 --test-host root@debian-vm --test-host root@ubuntu-vm
```

The script does the whole release and stops at the first problem:

1. checks: on `main`, clean, in sync with `origin`, tag not taken, version newer than
   `Cargo.toml`, entries under `## Unreleased`;
2. bumps `Cargo.toml`/`Cargo.lock`, renames `## Unreleased` to `## <ver> — <date>` (that
   section becomes the release notes);
3. `scripts/build.sh` (tests + both `.deb`s);
4. with `--test-host`: `scripts/test-host.sh` dry-runs the built package on each host under
   the production limits (prints memory peak and CPU time; nothing installed or sent);
5. asks before pushing (`--yes` skips the question); anything failing up to here undoes
   the version bump;
6. commits `Release <ver>`, pushes `main`, waits for CI, tags `v<ver>`, pushes the tag,
   waits for the release workflow and checks that every asset is there.

`scripts/test-host.sh user@host …` also works on its own after `scripts/build.sh`.

The workflow checks that the tag matches `Cargo.toml`, builds, and creates the GitHub
release with `secpipe_<ver>_{amd64,arm64}.deb`, the stable-named
`secpipe_{amd64,arm64}.deb` (what `releases/latest/download/` serves), `SHA256SUMS`,
`install.sh` (the one-line installer; test changes to it in a container first) and the
macOS binary `secpipe_<ver>_macos_arm64.tar.gz` (+ `.sha256`).

**Signing.** The release job signs `SHA256SUMS` with minisign (`SHA256SUMS.minisig`) using
the repository secret `MINISIGN_SECRET_KEY` (an unencrypted minisign Ed25519 secret key,
`minisign -G -E -W`), and checks the result against `minisign.pub`. Agents only install
releases signed by a key in `minisign.pub`; `install.sh` carries the same key in
`RELEASE_KEY` (CI checks they match). To rotate: add the new public key to `minisign.pub`
(and `install.sh`), release, wait until the fleet runs that release, then switch the secret
to the new key and drop the old one in the next release.

The Debian `Maintainer` field comes from the repository variable `DEB_MAINTAINER`
(Settings → Secrets and variables → Actions → Variables), with a built-in fallback. Locally:
`DEB_MAINTAINER="Your Name <you@example.com>" scripts/build.sh`.

## Documentation map

| File | Audience |
|---|---|
| `README.md` | users: what it is, install, everyday use |
| `docs/INSTALL.md` `docs/CONFIGURATION.md` `docs/CHECKS.md` `docs/OPERATIONS.md` | users / operators (shipped in the package) |
| `DEVELOPMENT.md` (this file) | contributors |
| `CONTRIBUTING.md` | PR checklist |
| `AGENTS.md` (+ `CLAUDE.md`) | AI coding agents |
| `SECURITY.md` | vulnerability reporting |

## Roadmap

| Phase | Scope |
|---|---|
| 1 ✅ | config, Sentry, S3 reports, updates/ssh/network/disk/processes, .deb, timers |
| 2 | baseline snapshot + diff: cron, systemd units, authorized_keys, sudoers, UID 0, listeners, SUID; dpkg md5sums integrity |
| 3 | YARA-X (cargo feature) + known-bad hash lists on hot paths (`lite`) / full disk (`full`); signed rule bundles from the `rules/` prefix |
| 4 | optional ClamAV/Trivy/Lynis integration when installed; signed releases + self-update |
