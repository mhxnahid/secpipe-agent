# Checks and findings reference

Every finding has a stable identity: **check** + **key**. In Sentry it is one issue per
host per finding (fingerprint `secpipe / <host> / <check> / <key>`); repeats update the same
issue. Keys with a `:` suffix carry a variable part (a path, port or mount).

Use this page to triage a Sentry issue: find the key, run **Verify** on the host, then
**Fix** or **Silence**. After fixing, resolve the issue in Sentry; if the problem
returns, Sentry reopens it as a regression.

Run one check on a host without reporting:

```bash
sudo secpipe check <name>          # human output
sudo secpipe check <name> --json   # includes the check's data section
```

Severity: `fatal` > `error` > `warning` > `info`. Only `sentry.min_severity` (default
`warning`) and above are sent.

Schedules: all current checks run on both `daily` and `weekly`; no check is weekly-only or
`full`-only yet.

---

## `updates`

Needs: `apt-get`. Skipped on non-apt systems.

| Key | Sev | Meaning | Verify | Fix | Silence |
|---|---|---|---|---|---|
| `uu-disabled` | warning | unattended-upgrades not installed, or `APT::Periodic::Unattended-Upgrade` ≠ `1` | `apt-config dump \| grep Unattended-Upgrade` | `secpipe setup updates` | `checks.updates.enabled = false` |
| `uu-never-ran` | warning | enabled, but no `/var/log/unattended-upgrades/unattended-upgrades.log` (2-day grace after enabling) | `systemctl list-timers apt-daily-upgrade.timer` | `systemctl enable --now apt-daily-upgrade.timer`; run `unattended-upgrade -d` once | — |
| `uu-stale` | warning | log not written for `stale_days` | `ls -l /var/log/unattended-upgrades/` | check the apt timers and `journalctl -u apt-daily-upgrade` | raise `stale_days` |
| `uu-errors` | error | `ERROR`/`CRITICAL`/traceback/dpkg errors in the log since yesterday | `grep -E 'ERROR\|CRITICAL' /var/log/unattended-upgrades/unattended-upgrades.log \| tail` | usually a dpkg lock, broken package or conffile prompt: `apt-get -f install`, `dpkg --configure -a` | — |
| `pending` | warning | security updates are available and unattended-upgrades hasn't run for ≥2 days (or is disabled) | `apt-get -s upgrade \| grep -- -security` | `apt-get upgrade`, then fix why automation didn't | — |
| `reboot` | warning | `/var/run/reboot-required` older than `reboot_warn_days` | `cat /var/run/reboot-required.pkgs` | reboot in a maintenance window | raise `reboot_warn_days` |
| `kernel` | warning | newer kernel installed than running (on hosts whose kernel packages don't create `/var/run/reboot-required`) | `uname -r; ls /boot/vmlinuz-*` | reboot | — |
| `secpipe-update-failed:<version>` | warning | the secpipe server asked for `<version>`, the automatic update (`secpipe-update.service`) failed in the last 8 days, and the host still runs the old version. The details say why: unsigned or wrongly signed release, download or apt error, or the new version failed its check and was rolled back. Retried after each report while the server asks for that version | `journalctl -u secpipe-update.service`; `cat /var/lib/secpipe/update-status.json` | `sudo secpipe update --to <version>` shows the error; or change the agent version on the server | resolves when the server stops asking for that version |

## `ssh`

Needs: root (`sshd -T`). Skipped if sshd is absent.

| Key | Sev | Meaning | Verify | Fix | Silence |
|---|---|---|---|---|---|
| `root-password` | error | `PermitRootLogin yes` **and** password/keyboard-interactive auth | `sshd -T \| grep -E 'permitrootlogin\|passwordauth\|kbdinteractive'` | confirm key login works, then `/etc/ssh/sshd_config.d/10-hardening.conf`: `PermitRootLogin prohibit-password`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`; `sshd -t && systemctl reload ssh` | — |
| `root-login` | warning | `PermitRootLogin` not in `allowed_root_login` | same | as above | add the value to `allowed_root_login` |
| `password-auth` | warning | password or keyboard-interactive auth enabled | same | `PasswordAuthentication no` once all users have keys | `allow_password_auth = true` |

## `network`

Needs: root (to map sockets to processes). Uses `ufw`, `nft`, `iptables`, `ip` if present.

| Key | Sev | Meaning | Verify | Fix | Silence |
|---|---|---|---|---|---|
| `no-firewall` | warning | no ufw active, no nftables input chain with drop/reject policy, no iptables `INPUT DROP`, and ports listen on non-loopback addresses | `ufw status; nft list ruleset \| grep 'hook input'` | `ufw default deny incoming; ufw allow 22/tcp; ufw enable` (allow SSH first!) | `require_firewall = false` |
| `docker-bypass:<ports>` | **error** on hosts with a public IPv4, **warning** otherwise | `docker-proxy` listens on ports ufw does not allow. Docker's iptables rules skip ufw, so these are reachable anyway | `ss -tlnp \| grep docker-proxy; ufw status` | publish as `127.0.0.1:<p>:<p>` (or a specific LAN IP) in compose, or drop the `ports:` mapping; or allow it in ufw if intended | `ignore_ports = [..]` |
| `no-fail2ban` | warning | SSH listens on the network with password auth and fail2ban isn't active | `systemctl is-active fail2ban` | disable password auth (preferred) or `apt install fail2ban` | `require_fail2ban = false` |

Data section: `exposed_listeners` (port, address, process), `firewall`
(`ufw`/`nftables`/`iptables`/`none`), `public_ipv4`, `fail2ban_active`.

Notes: the SSH listener is matched by the port from `sshd -T`, so socket-activated sshd
(Ubuntu 24.04, owned by `systemd`) is detected. Hosts behind cloud NAT have no public IP on
an interface and are treated as LAN hosts.

## `disk`

| Key | Sev | Meaning | Verify | Fix | Silence |
|---|---|---|---|---|---|
| `space:<mount>` | warning | used space ≥ `warn_pct` | `df -h <mount>` | clean up / grow the volume (`journalctl --vacuum-size`, `docker system prune`, old logs) | `ignore_mounts`, `warn_pct` |
| `inodes:<mount>` | warning | used inodes ≥ `inode_warn_pct` | `df -i <mount>` | find many-small-file dirs: `du --inodes -x <mount> \| sort -n \| tail` | `inode_warn_pct` |

Pseudo filesystems and `/proc /sys /dev /run /snap /var/lib/docker /var/lib/containers` are
skipped; bind mounts of the same device are reported once.

## `processes`

Needs: root. Inspects every process, including inside containers (via `/proc/<pid>/root`
and each network namespace).

| Key | Sev | Meaning | Verify | Fix | Silence |
|---|---|---|---|---|---|
| `miner:<comm>` | **fatal** | name/exe/cmdline contains a `miner_names` entry | `ps -o pid,user,etime,args -p <pid>; ls -l /proc/<pid>/exe` | treat as compromise: isolate, capture `/proc/<pid>/{exe,cmdline,environ}`, find the entry point (cron, systemd, container image, web app), rotate credentials, rebuild if unsure | (only if a false positive) `allow_exe` |
| `pool-port:<ip>:<port>` | error | established connection to a typical mining-pool port | `ss -tnp \| grep <ip>` | identify the process; same as `miner` if unexplained | adjust `pool_ports` |
| `deleted:<path>` | error | process runs from a binary that no longer exists on disk (classic malware trick) | `ls -l /proc/<pid>/exe; cat /proc/<pid>/cmdline \| tr '\0' ' '` | if not a just-removed package: investigate as compromise; copy `/proc/<pid>/exe` before killing | `allow_exe` |
| `memfd:<comm>` | error | process runs from an anonymous memory file (fileless execution). runc/crun re-exec is ignored | as above | investigate as compromise | `allow_exe` |
| `tmp-exe:<path>` | error | executable runs from `suspicious_dirs` (`/tmp`, `/dev/shm`, …) | `ls -la <path>; ps -o args -p <pid>` | usually a dropper; investigate. Legit installers rarely run from there for long | `allow_exe` |
| `busy-unpackaged:<exe>` | warning | host process above `cpu_warn_pct` whose binary no dpkg package owns | `dpkg -S <exe>; top -p <pid>` | if it's your app, allowlist it; if unknown, investigate as a miner | `allow_exe = ["/opt/app/*"]` |
| `restart-needed` | warning | processes still run a binary that was replaced on disk by an update — security fixes not active | details list paths + pids | restart those services (`systemctl restart <svc>`), or reboot | — |

Data section: `processes_scanned`, `busy_processes`, `restart_needed`.

---

## `apps`

Needs: root (to read `.env` files and projects owned by other users). Reads files only: it
never runs PHP, Python, Node or a package manager. Config: `[checks.apps]`.

Finds application projects (explicit `paths`, plus discovery under `/var/www`, `/srv`,
`/opt`, `/home`) and does two things:

1. **Package inventory** for vulnerability matching. Sources per project:
   - PHP: `composer.lock` (`packages`; `packages-dev` with `include_dev`), or
     `vendor/composer/installed.json` when there is no lock file
   - Node: `package-lock.json` / `npm-shrinkwrap.json` (lockfile v1–v3), `pnpm-lock.yaml`
     (v5–v9), `yarn.lock` (classic and berry), `bun.lock` (text format; not `bun.lockb`).
     yarn, bun and pnpm v9 lock files do not mark development dependencies, so all their
     packages are listed whatever `include_dev` says
   - Rust: `Cargo.lock` (crates from a registry; workspace members, path and git
     dependencies are skipped). A deployed binary without its `Cargo.lock` yields nothing
   - Python: `poetry.lock`, `uv.lock`, `Pipfile.lock`, exact pins (`name==1.2.3`) in
     `requirements*.txt`, and installed packages in `venv/`, `.venv/`, `env/`
     (`*.dist-info`). Unpinned requirements files without a lock file or virtualenv say
     nothing about installed versions and yield no packages

   The agent does not match versions against vulnerability databases itself. A **secpipe
   server** does: it scans the inventory centrally and reports findings under the check
   name `vulns`, one per project and package, key `<path>:<type>/<name>` (for example
   `/var/www/shop:composer/guzzlehttp/guzzle`), with the advisories, installed and fixed
   versions in the details. Without a server the inventory is only kept in the report.

2. **Configuration findings:**

| Key | Sev | Meaning | Verify | Fix | Silence |
|---|---|---|---|---|---|
| `laravel-debug:<path>` | error | `.env` has `APP_DEBUG=true` while `APP_ENV` is not `local`/`development`/`dev`/`testing`: error pages show stack traces and environment values (DB passwords, keys) | `grep -E '^APP_(ENV\|DEBUG)=' <path>/.env` | set `APP_DEBUG=false`, then `php artisan config:cache` | `ignore` |
| `app-key:<path>` | warning | Laravel project whose `.env` has no `APP_KEY` | `grep -c '^APP_KEY=.' <path>/.env` | `php artisan key:generate` (data encrypted with an old key needs that key) | `ignore` |
| `env-readable:<path>` | warning | a project's `.env` is readable by every local user | `stat -c '%a %U:%G' <path>/.env` | `chmod 640 <path>/.env`; owner = deploy user, group = web server group | `ignore` |
| `public-secrets:<path>` | error | `public/.env` or `public/.git` exists in a PHP project: the web server may serve it | `ls -la <path>/public/.env <path>/public/.git; curl -sI https://<site>/.env` | remove them from `public/` (keep `.env` in the project root; deploy without `.git`) | `ignore` |
| `storage-world-writable:<path>` | warning | Laravel `storage/` is writable by every local user | `stat -c '%a %U:%G' <path>/storage` | `chmod -R o-w <path>/storage`; give the web server's group write access instead | `ignore` |

Secret values (`APP_KEY`, passwords) are never copied into findings or the report.

Data section:

```jsonc
"data": {
  "projects": [
    {
      "path": "/var/www/shop",
      "kinds": ["laravel", "php", "node"],      // laravel | php | node | python | rust
      "packages": [
        { "type": "composer", "name": "laravel/framework", "version": "v10.48.4", "source": "composer.lock" },
        { "type": "npm", "name": "axios", "version": "1.6.8", "source": "package-lock.json" }
      ]
    }
  ],
  "errors": [],          // unreadable / unparsable / oversized (> 25 MB) files
  "truncated": false     // discovery stopped after 20,000 directories
}
```

`type` is the package-URL type (`composer`, `npm`, `pypi`, `cargo`); Python names are
normalized (PEP 503: lowercase, `-`).

---

## `secpipe scan` (development machines, CI)

Not a scheduled check: a command you run in a checkout. Works on Linux and macOS and needs
no root. Config: `[scan]`.

Vulnerabilities are matched in one of two ways:

- **Enrolled with a secpipe server** (`secpipe enroll --kind workstation …`, no root): the
  package inventory is uploaded, the server answers with the vulnerable packages and keeps
  the inventory, so the machine and its projects show up there. No Trivy needed locally.
  `--local` (or `[scan] server = false`) skips the server for one run. If the server can't
  be reached, the local Trivy is used and the summary says nothing was uploaded.
- **Not enrolled:** a local [Trivy](https://trivy.dev), when installed. Nothing is sent
  anywhere. Without Trivy the packages are only listed.

```bash
secpipe scan                      # projects under [scan] roots, else the current directory
secpipe scan ~/projects/shop      # one repository (sub-projects are found too)
secpipe scan --details            # with each finding's details, fix and silence line
secpipe scan --fail-on error      # exit status 1 if anything is error or worse (git hook, CI)
secpipe scan --local              # do not contact the secpipe server
secpipe scan --no-vulns           # only list packages and check settings
secpipe scan --json               # machine-readable; also saved as last-scan.json
```

It uses the `apps` discovery and inventory above (development dependencies included by
default) and reports, per project:

| Check | Key | Sev | Meaning | Fix | Silence |
|---|---|---|---|---|---|
| `vulns` | `<path>:<type>/<name>` | error (critical/high advisory), warning (medium), info (low/unknown) | the locked version of a package has known vulnerabilities (matched by the secpipe server or the local Trivy; otherwise the summary says vulnerabilities were not checked) | the details name the fixed versions and the update command | `[scan] ignore = ["<type>/<name>"]` (every project) or the full key (one project) |
| `apps` | `laravel-debug:<path>`, `app-key:<path>`, `public-secrets:<path>` | as in the table above | as above | as above | `[scan] ignore` with the key |

`env-readable` and `storage-world-writable` are not reported by `scan`: file modes on a
single-user development machine say little.

Each project carries `repo` (the git remote without scheme, credentials or `.git`, e.g.
`github.com/acme/shop`) and `subdir` (its directory inside the repository), so the same
project is recognizable on another machine. Remotes that are local paths are left out.

What an upload contains: OS, architecture, agent version, and per project its path, `repo`,
`subdir`, kinds, package names and versions, and the `apps` findings above. No file
contents. A scan of the configured `[scan] roots` (no path argument) replaces what the
server knows about the machine; a scan of given paths only adds or updates those projects.
`[scan] ignore` applies to what `scan` prints and to the uploaded `apps` findings; the
server computes its own `vulns` findings from the inventory.

### `secpipe ui`

A terminal browser for the same result: projects (worst severity, finding count) on the
left, their findings on the right, the selected finding's details, advisories and fix
below. It opens the saved `last-scan.json` and scans when there is none or when paths are
given (`secpipe ui ~/projects`); `r` rescans (it runs `secpipe scan --json` with the same
`-c`, paths, `--local` and `--no-vulns`, so server upload and the Trivy fallback work as
above). Needs a terminal; Linux and macOS.

| Key | Action |
|---|---|
| `tab` / `←` `→` | switch pane (projects, findings, details) |
| `↑` `↓` / `j` `k`, `g` `G`, `PgUp` `PgDn` | move, scroll the details |
| `/` | filter findings by text (title, key, check, project path); `Esc` clears |
| `s` | minimum severity: all → warning → error |
| `r` | rescan |
| `y` | copy the finding's `Fix:` line (pbcopy / wl-copy / xclip / xsel, else OSC 52, which also works over SSH in most terminals) |
| `i` | ignore this finding (its exact key), asks for a reason |
| `I` | ignore this vulnerable package (`<type>/<name>`) in every project |
| `q` / `Esc` | quit |

`i` and `I` write the whole `[scan] ignore` list to `conf.d/90-ui-ignores.toml` next to the
config `scan` reads (`~/.config/secpipe/conf.d/` for a user, `/etc/secpipe/conf.d/` for
root or the directory of `-c`), each entry with its reason and date as a comment. A list in
a later file replaces earlier ones, so the file repeats the entries from other files; edit
or delete it freely. Without root, once `~/.config/secpipe/conf.d/` exists `scan` reads the
per-user config instead of a readable `/etc/secpipe/config.toml`.

The result is kept in `$XDG_STATE_HOME/secpipe/last-scan.json` (default
`~/.local/state/secpipe/`; for root: `<state_dir>/last-scan.json`), next to the SBOM handed
to Trivy (`scan.cdx.json`).

---

## Report JSON

`secpipe run --json`, `/var/lib/secpipe/last-<schedule>.json` and the S3 objects share
this shape:

```jsonc
{
  "agent_version": "0.4.0",
  "host": "web-01",
  "environment": "production",
  "os": "ubuntu-24.04",
  "kernel": "6.8.0-155-generic",
  "arch": "x86_64",
  "profile": "lite",
  "schedule": "daily",
  "started_at": "2026-12-13T07:24:14Z",
  "duration_ms": 8012,
  "checks": [
    {
      "name": "network",
      "status": "findings",            // ok | findings | skipped | error
      "duration_ms": 1412,
      "message": null,                 // reason when skipped / error
      "findings": [
        {
          "check": "network",
          "key": "docker-bypass:222, 3000",
          "severity": "warning",       // info | warning | error | fatal
          "title": "Docker exposes port(s) 222, 3000 to the network, bypassing ufw",
          "details": "…"
        }
      ],
      "data": { "firewall": "ufw", "public_ipv4": [], "exposed_listeners": [] }
    }
  ]
}
```

## Sentry event shape

| Field | Value |
|---|---|
| message | `[<host>] <title>` + details |
| level | finding severity |
| logger | `secpipe` |
| server_name | host |
| environment | `host.environment` |
| release | `secpipe@<version>` |
| tags | `check`, `host`, `os`, `profile`, `schedule`, `arch` |
| fingerprint | `["secpipe", host, check, key]` |

Search examples in Sentry: `check:processes`, `host:web-01`, `level:fatal`.
