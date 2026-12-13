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

## Report JSON

`secpipe run --json`, `/var/lib/secpipe/last-<schedule>.json` and the S3 objects share
this shape:

```jsonc
{
  "agent_version": "0.2.0",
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
