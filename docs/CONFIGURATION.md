# Configuration reference

The annotated example with every default is [`config.example.toml`](../config.example.toml)
(installed at `/usr/share/doc/secpipe/config.example.toml`). This page explains how the
configuration is assembled and what each key does.

## Load order

1. Built-in defaults (every key has one; an empty config is valid).
2. Main file: `/etc/secpipe/config.toml`, or the path given with `-c/--config`.
   A missing *default* path is fine; a missing explicit `--config` path is an error.
3. Drop-ins: `<config dir>/conf.d/*.toml`, sorted by file name, **deep-merged**:
   tables merge key by key, scalars and arrays are replaced whole.
4. Environment variables (highest priority):

| Variable | Sets |
|---|---|
| `SECPIPE_SENTRY_DSN` | `sentry.dsn` |
| `SECPIPE_S3_ACCESS_KEY` | `s3.access_key` |
| `SECPIPE_S3_SECRET_KEY` | `s3.secret_key` |
| `SECPIPE_SERVER_TOKEN` | `server.token` |

`secpipe scan` run without root and without `-c` reads `~/.config/secpipe/config.toml`
(`$XDG_CONFIG_HOME/secpipe/config.toml`) and its `conf.d/` instead, when that file exists;
otherwise the host config if readable, else the defaults.

An empty string unsets an optional value set by an earlier layer, e.g. `dsn = ""` in a
later drop-in turns Sentry off (same for `host.name`, `heartbeat.url`, `s3.secret_key`,
`s3.secret_key_file`).

Unknown keys are rejected with an error that names the key. Inspect the result with
`secpipe config` (secrets masked).

### Suggested drop-in naming

| File | Content | Managed by |
|---|---|---|
| `05-server.toml` | secpipe server URL | `secpipe enroll` |
| `10-fleet.toml` | DSN, environment | fleet tooling, identical everywhere |
| `20-s3.toml` | S3 endpoint/key | fleet tooling |
| `50-host.toml` | host name, profile, exceptions | per host |
| `80-configure.toml` | settings changed with `secpipe configure` | the interactive editor |
| `90-local.toml` | temporary local overrides | humans on the box |

`secpipe configure` writes only the values that differ from all the other files, so fleet
files keep working underneath it. It warns when a later file (e.g. `90-local.toml`)
overrides something you just set.

## `[host]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | system hostname | `host` tag in Sentry, S3 path segment |
| `environment` | string | `"production"` | Sentry environment |
| `profile` | `"lite"` \| `"full"` | `"lite"` | `full` enables heavy weekly scanners (none yet; Phase 3) |
| `state_dir` | path | `/var/lib/secpipe` | where `last-<schedule>.json` is written |

## `[sentry]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `dsn` | string | unset | Sentry DSN, e.g. `https://<key>@o0.ingest.sentry.io/<project-id>`. Unset = no events sent |
| `min_severity` | `info`\|`warning`\|`error`\|`fatal` | `warning` | findings below this stay in the JSON report only |
| `timeout_secs` | int | `20` | HTTP timeout for all outbound calls (Sentry, S3, heartbeat) |

## `[s3]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | upload the JSON report after every run |
| `endpoint` | URL | `""` | e.g. `https://s3.example.com` (required when enabled) |
| `bucket` | string | `"secpipe"` | |
| `region` | string | `"us-east-1"` | your AWS region; any value works for most self-hosted stores |
| `access_key` | string | `""` | required when enabled |
| `secret_key` | string | unset | prefer `secret_key_file` |
| `secret_key_file` | path | `/etc/secpipe/s3.secret` | file containing only the secret (mode 600) |
| `prefix` | string | `"reports"` | object key prefix |
| `path_style` | bool | `true` | `https://host/bucket/key`; set `false` for virtual-host style |

Object keys: `<prefix>/<host>/YYYY/MM/DD/HHMMSS-<schedule>.json` (UTC) and
`<prefix>/<host>/latest-<schedule>.json`. `doctor` writes `<prefix>/<host>/doctor.txt`.

## `[heartbeat]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `url` | URL | unset | called after every `run`, e.g. a Sentry Cron Monitor check-in URL `https://o0.ingest.sentry.io/api/<project-id>/cron/<slug>/<public-key>/?status=ok`, so you're alerted when a host stops reporting |
| `method` | `get` \| `post` | `get` | HTTP method for `url` (some heartbeat services need `post`) |

## `[server]`

Report to a secpipe server (a central collector that stores reports, tracks hosts and
sends alerts for many servers or customers). `secpipe enroll --server <url> --token <enroll-token>`
writes `url` to `conf.d/05-server.toml` and the host token to `token_file`.

`--kind workstation` (the default without root, and on macOS) registers a development
machine: it uploads `secpipe scan` results instead of scheduled reports, and the server
does not expect it to report daily. Without root, the drop-in and the token go to
`~/.config/secpipe/conf.d/05-server.toml` and `~/.config/secpipe/server.token`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `url` | URL | unset | server base URL; unset = no server reporting |
| `token` | string | unset | host token (env `SECPIPE_SERVER_TOKEN`); prefer `token_file` |
| `token_file` | path | `/etc/secpipe/server.token` | file holding the host token (mode 600) |
| `outbox_max` | int | `30` | reports kept in `<state_dir>/outbox/` while the server can't be reached; sent oldest first on the next successful run |

Server reporting works alongside `[sentry]` and `[s3]`; with a server you normally set
neither on the host, because the server forwards alerts and stores reports.

Protocol (JSON over HTTPS), for anyone implementing a compatible server:

| Request | Body / headers | Response |
|---|---|---|
| `POST /api/v1/enroll` | `{token, machine_id, hostname, name?, os, kernel, arch, agent_version, kind?}` (`kind`: `server` or `workstation`) | `{host, client, token}` |
| `POST /api/v1/scan` | `Authorization: Bearer <host token>`, `{agent_version, os, arch, complete, record, projects: [{path, repo?, subdir?, kinds, packages, findings}]}` (`complete`: this is the machine's whole inventory; `record: false`: match only) | `{vulnerable: [{type, name, version, advisories: [{id, severity, title, fixed, url}]}]}` |
| `POST /api/v1/report` | `Authorization: Bearer <host token>`, the report JSON (`secpipe run --json`) | 2xx accepted; 4xx rejected (not retried); 5xx/network error → outbox |
| `GET /api/v1/whoami` | `Authorization: Bearer <host token>` | `{host, client}` (used by `doctor`) |

Replies to `report`, `scan` and `whoami` may include `"agent": {"version": "1.2.3"}`: the
secpipe version the server wants this host to run. Agents from 0.5.1 on write it to
`<state_dir>/update-wanted`, which `secpipe-update.service` acts on when automatic updates
are on (see [OPERATIONS.md](OPERATIONS.md#automatic-agent-updates)); `secpipe scan` only
mentions it. Older agents ignore it.

## `[checks.updates]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `reboot_warn_days` | `3` | report `reboot` once `/var/run/reboot-required` is this old |
| `stale_days` | `3` | report `uu-stale` when unattended-upgrades hasn't logged for this long |

## `[checks.ssh]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `allowed_root_login` | `["no","prohibit-password","without-password","forced-commands-only"]` | accepted `PermitRootLogin` values |
| `allow_password_auth` | `false` | `true` silences `password-auth` |

## `[checks.network]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `require_firewall` | `true` | report `no-firewall` |
| `docker_bypass` | `true` | report Docker-published ports that ufw does not allow |
| `require_fail2ban` | `true` | report SSH-with-passwords without fail2ban |
| `ignore_ports` | `[]` | TCP ports intentionally exposed; excluded from all network findings |

## `[checks.disk]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `warn_pct` | `90` | space used % threshold |
| `inode_warn_pct` | `90` | inode used % threshold |
| `ignore_mounts` | `[]` | exact mount points to skip |

## `[checks.processes]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `suspicious_dirs` | `/tmp /var/tmp /dev/shm /run/shm /dev/mqueue` | executables running from these are reported |
| `miner_names` | xmrig, kinsing, stratum+tcp, … (see `secpipe config`) | lowercase substrings matched against name + exe + cmdline. Setting this **replaces** the list |
| `pool_ports` | `3333 4444 5555 7777 14433 14444 45560 45700` | established connections to these remote ports are reported |
| `cpu_sample_secs` | `5` | CPU sampling window (also the minimum duration of the check) |
| `cpu_warn_pct` | `90.0` | per-process CPU % (100 = one core) above which unpackaged binaries are reported |
| `allow_exe` | `[]` | exact exe paths or prefixes ending in `*` that are never reported by this check |

## `[checks.apps]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `paths` | `[]` | project directories always inspected |
| `discover` | `true` | also find projects under `roots` (a directory with `composer.lock`, `composer.json`, `artisan`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pyproject.toml` or `requirements*.txt`) |
| `roots` | `/var/www /srv /opt /home` | where discovery starts |
| `max_depth` | `4` | directory levels searched below each root |
| `include_dev` | `false` | include development dependencies (composer `packages-dev`, npm `dev`, Pipfile `develop`) in the inventory |
| `skip_paths` | `[]` | path prefixes never inspected (discovery and `paths`) |
| `ignore` | `[]` | exact finding keys never reported, e.g. `"env-readable:/var/www/shop"` |

Discovery skips hidden directories, `vendor`, `node_modules`, `storage`, `target`,
`bootstrap/cache`, `__pycache__` and virtualenvs, never follows symlinks, and stops after
20,000 directories.

## `[scan]`

For `secpipe scan` (development machines and CI; see
[CHECKS.md](CHECKS.md#secpipe-scan-development-machines-ci)). Independent of `[checks.apps]`.

| Key | Default | Meaning |
|---|---|---|
| `roots` | `[]` | directories searched when `secpipe scan` gets no path, e.g. `["~/projects"]`; empty = the current directory |
| `max_depth` | `4` | directory levels searched below each root or given path |
| `include_dev` | `true` | include development dependencies |
| `skip_paths` | `[]` | path prefixes never inspected (`~` allowed) |
| `ignore` | `[]` | finding keys never reported: an exact key, or `"<type>/<name>"` (e.g. `"npm/lodash"`) for that package in every project. `secpipe ui` (`i` / `I`) maintains it in `conf.d/90-ui-ignores.toml` |
| `vulns` | `true` | match packages against vulnerability databases (`false` = always `--no-vulns`) |
| `server` | `true` | when enrolled with a secpipe server: upload the inventory and let the server match it (`false` = always `--local`) |
| `trivy` | `"trivy"` | Trivy binary: a name on `PATH` or a path |
| `trivy_timeout_secs` | `600` | the first run downloads Trivy's database, which can take minutes |

## Examples

Silence an intentional public port and a known busy app:

```toml
# /etc/secpipe/conf.d/50-host.toml
[checks.network]
ignore_ports = [8443]

[checks.processes]
allow_exe = ["/opt/myapp/*"]
```

Staging host, only errors and worse go to Sentry:

```toml
[host]
environment = "staging"

[sentry]
min_severity = "error"
```
