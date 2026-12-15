# Operations

Running secpipe across many hosts: one-time server-side setup, rollout, triage.

## What you need

| Component | Required | Notes |
|---|---|---|
| Sentry | yes (for alerts) | sentry.io, self-hosted Sentry, or any server speaking the Sentry envelope API |
| S3-compatible storage | optional | AWS S3, MinIO, Garage, Ceph RGW… for full JSON reports |

Hosts need outbound HTTPS to both. Nothing connects *to* the hosts.

## Sentry

1. Create a project for host security findings (platform: *Other*). One project for all
   hosts keeps triage in one place; use `host.environment` to separate prod/staging.
2. Copy its DSN: *Project → Settings → Client Keys (DSN)*.
3. Alerts: *Project → Settings → Alerts* — email or a webhook (Slack, Discord, Teams,
   Google Chat…). Recommended: alert on new issues and regressions.
4. Optional heartbeat per host: create a Sentry *Cron Monitor* (schedule: daily, with a
   margin of a few hours for the random delay) and put its HTTP check-in URL
   `https://o0.ingest.sentry.io/api/<project-id>/cron/<monitor-slug>/<public-key>/?status=ok`
   in that host's `[heartbeat] url`. Any GET/POST heartbeat service works too
   (healthchecks.io, Uptime Kuma, …; set `method`). You're alerted when a
   host stops reporting (powered off, agent broken, network blocked).

Useful issue searches: `check:processes`, `host:web-01`, `level:fatal`.

## S3 bucket and agent credential

Bucket layout (default bucket `secpipe`, prefix `reports`):

```
secpipe/
  reports/<host>/YYYY/MM/DD/HHMMSS-<schedule>.json   agents write (PutObject)
  reports/<host>/latest-<schedule>.json              agents write
  reports/<host>/doctor.txt                          agents write (secpipe doctor)
  rules/                                             agents read (planned: signed rule bundles)
  releases/                                          agents read (planned: signed packages)
```

Give agents a dedicated credential with the least-privilege policy in
[`deploy/s3-agent-policy.json`](../deploy/s3-agent-policy.json) (standard S3/IAM
policy JSON, works for AWS S3, MinIO and most compatible stores): **write-only** to `reports/*`, **read-only**
to `rules/*` and `releases/*`. Agents cannot list, read or delete other hosts' reports.

Create the bucket with admin credentials, e.g. with curl's SigV4 support:

```bash
curl --aws-sigv4 "aws:amz:us-east-1:s3" --user "$ADMIN_KEY:$ADMIN_SECRET" \
  -X PUT https://s3.example.com/secpipe
```

Then create the policy and a user/access key bound to it in your storage's console or
admin CLI (MinIO: `mc admin policy create` + `mc admin user add` + `mc admin policy
attach`). Store the key pair in your password manager; hosts get it via `20-s3.toml` and
`/etc/secpipe/s3.secret` ([INSTALL.md §4](INSTALL.md#4-optional-s3-reports)).

Rotate: create a second key, roll it out, delete the old one.

Read a host's latest report (admin credentials):

```bash
curl -s --aws-sigv4 "aws:amz:us-east-1:s3" --user "$ADMIN_KEY:$ADMIN_SECRET" \
  https://s3.example.com/secpipe/reports/web-01/latest-daily.json \
  | jq '.checks[] | {name, status, findings: [.findings[].title]}'
```

## Many customers: a secpipe server

With servers for several customers, a secpipe server keeps credentials off the hosts and
gives you one place to see everything. The agent's side:

- `secpipe enroll` (or the installer with `SECPIPE_SERVER` + `SECPIPE_ENROLL_TOKEN`)
  registers the host under the customer the enroll token belongs to, and stores a
  per-host token in `/etc/secpipe/server.token`. Revoking the host on the server cuts it off.
- Each run posts the full report to the server; the server forwards findings to that
  customer's Sentry project, stores the report, and alerts when a host stops reporting.
- No Sentry DSN or S3 key on the host. If the server is unreachable, reports are queued
  in `/var/lib/secpipe/outbox/` and sent on the next run; `secpipe doctor` shows the backlog.
- Reinstalling the same machine (same `/etc/machine-id`) and enrolling again keeps its
  history and replaces its token.

The protocol is documented in [CONFIGURATION.md](CONFIGURATION.md#server).

## Automatic agent updates

With a secpipe server, upgrading the agent fleet doesn't need SSH. Off by default; per host:

```bash
sudo secpipe setup auto-update          # on   (--off to turn it off again)
# or at install time: … | sudo SECPIPE_AUTO_UPDATE=1 SECPIPE_SERVER=… SECPIPE_ENROLL_TOKEN=… sh
```

How it works:

1. On the server, set **Agent version** for a client (client settings), and optionally
   override it per host (host page → *Agent version*: a version to pin, `hold` to never ask
   that host, empty to follow the client). Roll out by moving one client first.
2. The server's reply to each report names that version. When it differs from the running
   one, `secpipe run` writes it to `/var/lib/secpipe/update-wanted`.
3. `secpipe-update.path` (enabled by `setup auto-update`) sees the file and starts
   `secpipe-update.service`, which runs `secpipe update --auto`: it removes the request,
   downloads the release, **refuses it unless `SHA256SUMS` is signed by the secpipe release
   key**, checks the package's checksum, installs it, and checks that the new binary runs
   and accepts this host's configuration. If that check fails, it reinstalls the previous
   version (kept in `/var/lib/secpipe/packages/`).
4. The outcome is in `/var/lib/secpipe/update-status.json`, `secpipe doctor` and
   `journalctl -u secpipe-update.service`. A failure becomes the finding
   `secpipe-update-failed:<version>`; the next report retries while the server still asks
   for that version. The server's host list marks hosts that run another version than
   asked.

The server only names a version: it can't send a package, and a server or mirror that
names a version nobody signed gets nothing installed. Downgrades work the same way (set an
older signed version). Without auto-update, `secpipe run` only prints what the server asks
for, and you upgrade with `sudo secpipe update --to <version>`.

Hosts on 0.5.0 or older need one manual upgrade first (`sudo secpipe update`, or the
install command); auto-update works from 0.5.1 on.

## Fleet rollout

secpipe has no rollout dependency: it's a `.deb` plus TOML drop-ins, so any tool works
(plain SSH, Ansible, Salt, Puppet, cloud-init, a golden image). Keep fleet-wide settings in
one file (`10-fleet.toml`: DSN, S3) and per-host settings in `50-host.toml`.

Plain SSH, one host:

```bash
H=admin@web-01
scp secpipe_<ver>_amd64.deb 10-fleet.toml "$H":
ssh "$H" 'sudo apt-get install -y ./secpipe_<ver>_amd64.deb \
  && sudo install -m 640 10-fleet.toml /etc/secpipe/conf.d/ \
  && printf "[host]\nname = \"web-01\"\n" | sudo tee /etc/secpipe/conf.d/50-host.toml >/dev/null \
  && sudo secpipe doctor && sudo secpipe test'
```

cloud-init (new VMs):

```yaml
write_files:
  - path: /etc/secpipe/conf.d/10-fleet.toml
    permissions: "0640"
    content: |
      [sentry]
      dsn = "https://<key>@o0.ingest.sentry.io/<project-id>"
runcmd:
  - curl -fsSL https://github.com/mhxnahid/secpipe-agent/releases/latest/download/install.sh | SECPIPE_VERSION=<ver> sh
```

### Per-host checklist

1. `dpkg --print-architecture` → pick the `.deb`.
2. Install + drop-ins; `secpipe doctor` shows all `[ ok ]`.
3. `secpipe test` → event visible in Sentry.
4. `secpipe run daily --dry-run` → for every finding decide: fix now, ticket, or silence in
   `50-host.toml` with a comment saying why.

### Coexisting with other tooling

secpipe installs `secpipe-daily.timer` / `secpipe-weekly.timer` in `/lib/systemd/system`.
Units with the same names in `/etc/systemd/system` (e.g. from earlier scripts) take
precedence — remove them before installing. If another tool already manages
unattended-upgrades, skip `secpipe setup updates`; the `updates` check still monitors it.

## Triage

1. Open the issue; tags give `host` and `check`; the title/fingerprint gives the key.
2. Look the key up in [CHECKS.md](CHECKS.md) → Verify / Fix / Silence.
3. Fixed → *Resolve* in Sentry (it reopens as a regression if it comes back). Accepted
   risk → silence in the host's config, then *Resolve*.
4. `fatal` (miner) → incident: isolate the host at the network level, keep it running for
   evidence, then investigate.
