//! `secpipe configure`: interactive editor for a host's settings.
//!
//! Edits the *effective* configuration and saves only the values that differ from the other
//! layers (config.toml and the other conf.d files) into one drop-in, `conf.d/80-configure.toml`.
//! The S3 secret goes to `s3.secret_key_file` (mode 0600), never into the TOML.
//! Nothing is written until "Save"; "Automatic security updates" applies immediately.

use crate::config::{self, Config, HttpMethod, Profile};
use crate::model::Severity;
use anyhow::{Context, Result, bail};
use dialoguer::{Confirm, Input, MultiSelect, Password, Select, theme::ColorfulTheme};
use std::io::{IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const DROPIN: &str = "80-configure.toml";
const UU_FILE: &str = "/etc/apt/apt.conf.d/52secpipe-unattended-upgrades";

struct Editor {
    t: ColorfulTheme,
    /// What is being edited: all layers merged (no env overrides).
    cfg: Config,
    /// All layers except our drop-in: the save is the difference to this.
    base: Config,
    /// New S3 secret, written on save.
    s3_secret: Option<String>,
    dirty: bool,
}

pub fn run(path: &Path) -> Result<()> {
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        bail!(
            "`secpipe configure` is interactive and needs a terminal.\n\
             For automation, write /etc/secpipe/conf.d/*.toml instead (see docs/CONFIGURATION.md)."
        );
    }
    if path == Path::new(config::DEFAULT_CONFIG) && !crate::util::is_root() {
        bail!("run as root: sudo secpipe configure");
    }
    restore_cursor_on_ctrl_c();

    let ours = config::conf_dir(path).join(DROPIN);
    let files = config::layer_files(path)?;
    let others: Vec<PathBuf> = files.iter().filter(|f| **f != ours).cloned().collect();
    let cfg = Config::from_table(config::merged_table(&files)?).context("fix the file named above, then re-run")?;
    let base = Config::from_table(config::merged_table(&others)?)?;
    let first_run = !ours.exists() && cfg.sentry.dsn.is_none() && cfg.server.url.is_none();
    let mut e = Editor { t: ColorfulTheme::default(), cfg, base, s3_secret: None, dirty: false };

    eprintln!("secpipe configure — changes are saved to {}", ours.display());
    let later: Vec<_> = files.iter().filter(|f| f.parent() == ours.parent() && f.file_name() > ours.file_name()).collect();
    if !later.is_empty() {
        let names: Vec<_> = later.iter().filter_map(|f| f.file_name()).map(|n| n.to_string_lossy()).collect();
        eprintln!("note: {} override this file where they set the same keys", names.join(", "));
    }
    eprintln!("Arrows to move, Enter to choose, Space to tick, Esc to go back.\n");

    if first_run {
        e.host()?;
        if e.confirm("Report to a secpipe server (central collector for many hosts)?", false)? {
            e.server(path)?;
        }
        if e.cfg.server.url.is_none() {
            e.sentry()?;
            e.s3()?;
        }
        e.heartbeat()?;
        e.checks()?;
    }

    let mut cursor = if first_run { 7 } else { 0 };
    loop {
        let items = [
            format!("Host              {}", e.host_summary()),
            format!("Central server    {}", e.server_summary()),
            format!("Sentry alerts     {}", e.sentry_summary()),
            format!("S3 reports        {}", e.s3_summary()),
            format!("Heartbeat         {}", e.heartbeat_summary()),
            format!("Checks            {}", e.checks_summary()),
            format!("Security updates  {}", updates_summary()),
            "Save and exit".to_string(),
            "Quit without saving".to_string(),
        ];
        let pick = Select::with_theme(&e.t)
            .with_prompt(if e.dirty { "Settings (unsaved changes)" } else { "Settings" })
            .items(&items)
            .default(cursor)
            .interact_opt()?;
        cursor = pick.unwrap_or(cursor);
        match pick {
            Some(0) => e.host()?,
            Some(1) => e.server(path)?,
            Some(2) => e.sentry()?,
            Some(3) => e.s3()?,
            Some(4) => e.heartbeat()?,
            Some(5) => e.checks()?,
            Some(6) => e.security_updates()?,
            Some(7) => match e.save(path, &ours) {
                Ok(()) => return e.after_save(path),
                Err(err) => eprintln!("\nnot saved: {err:#}\n"),
            },
            _ => {
                if !e.dirty || e.confirm("Discard unsaved changes?", false)? {
                    eprintln!("nothing saved");
                    return Ok(());
                }
            }
        }
    }
}

impl Editor {
    // ---------- sections ----------

    fn host(&mut self) -> Result<()> {
        let sys = crate::util::hostname();
        let name = self.text("Host name (Sentry `host` tag)", &self.cfg.host_name(), |_| Ok(()))?;
        self.cfg.host.name = (!name.is_empty() && name != sys).then_some(name);
        self.cfg.host.environment = self.text("Environment (Sentry `environment`)", &self.cfg.host.environment.clone(), |s| {
            if s.is_empty() { Err("required".into()) } else { Ok(()) }
        })?;
        let cur = (self.cfg.host.profile == Profile::Full) as usize;
        let p = self.select(
            "Profile",
            &["lite — cheap checks only (VMs with 1 GB RAM and up)", "full — adds heavy weekly scanners"],
            cur,
        )?;
        self.cfg.host.profile = if p == 1 { Profile::Full } else { Profile::Lite };
        self.dirty = true;
        Ok(())
    }

    /// Enrollment applies immediately (writes the token and conf.d/05-server.toml).
    fn server(&mut self, path: &Path) -> Result<()> {
        let dropin = config::conf_dir(path).join("05-server.toml");
        if let Some(u) = self.cfg.server.url.clone() {
            eprintln!("Enrolled with {u}.");
            let i = self.select("Central server", &["Keep as is", "Enroll again (new token or another server)", "Disconnect from the server"], 0)?;
            match i {
                1 => {}
                2 => {
                    if self.confirm("Stop sending reports to the server? (removes 05-server.toml and the host token)", false)? {
                        let _ = std::fs::remove_file(&dropin);
                        if let Some(f) = &self.cfg.server.token_file {
                            let _ = std::fs::remove_file(f);
                        }
                        self.cfg.server.url = None;
                        self.base.server.url = None;
                        eprintln!("disconnected; revoke the host in the server's admin UI as well");
                    }
                    return Ok(());
                }
                _ => return Ok(()),
            }
        } else {
            eprintln!("A secpipe server collects reports from many hosts and sends the alerts for them.\nYou need its URL and an enroll token from its admin UI (Clients → <client> → Enroll tokens).");
        }
        let url = self.text("Server URL (e.g. https://secpipe.example.com)", &self.cfg.server.url.clone().unwrap_or_default(), valid_http_url)?;
        let token = self.text("Enroll token (spe_…)", "", required)?;
        let name = self.text("Host name to register", &self.cfg.host_name(), required)?;
        match crate::enroll(path, &url, &token, Some(&name), None) {
            Ok(_) => {
                let u = url.trim_end_matches('/').to_string();
                self.cfg.server.url = Some(u.clone());
                self.base.server.url = Some(u);
            }
            Err(err) => eprintln!("enroll failed: {err:#}"),
        }
        eprintln!();
        Ok(())
    }

    fn sentry(&mut self) -> Result<()> {
        eprintln!("Findings are sent to a Sentry project. DSN: Sentry → Settings → Projects → <project> → Client Keys (DSN).");
        let dsn = self.text("Sentry DSN (empty = no alerts)", &self.cfg.sentry.dsn.clone().unwrap_or_default(), |s| {
            if s.is_empty() {
                return Ok(());
            }
            crate::report::sentry::Dsn::parse(s).map(|_| ()).map_err(|e| format!("{e:#}"))
        })?;
        self.cfg.sentry.dsn = (!dsn.is_empty()).then_some(dsn);
        if self.cfg.sentry.dsn.is_some() {
            let levels = [Severity::Info, Severity::Warning, Severity::Error, Severity::Fatal];
            let cur = levels.iter().position(|l| *l == self.cfg.sentry.min_severity).unwrap_or(1);
            let names: Vec<_> = levels.iter().map(|l| l.as_str()).collect();
            let i = self.select("Send findings of at least this severity", &names, cur)?;
            self.cfg.sentry.min_severity = levels[i];
        }
        self.dirty = true;
        Ok(())
    }

    fn s3(&mut self) -> Result<()> {
        let on = self.confirm("Upload full JSON reports to S3-compatible storage?", self.cfg.s3.enabled)?;
        self.cfg.s3.enabled = on;
        self.dirty = true;
        if !on {
            return Ok(());
        }
        let s = &self.cfg.s3.clone();
        self.cfg.s3.endpoint = self.text("Endpoint URL (e.g. https://s3.example.com)", &s.endpoint, valid_http_url)?;
        self.cfg.s3.bucket = self.text("Bucket", &s.bucket, required)?;
        self.cfg.s3.region = self.text("Region (any value works for most self-hosted stores)", &s.region, required)?;
        self.cfg.s3.prefix = self.text("Key prefix", &s.prefix, |_| Ok(()))?;
        self.cfg.s3.path_style =
            self.confirm("Path-style URLs? (yes for most self-hosted stores, no for AWS virtual-hosted buckets)", s.path_style)?;
        self.cfg.s3.access_key = self.text("Access key", &s.access_key, required)?;

        let have_secret = self.s3_secret.is_some() || self.cfg.s3_secret().is_ok_and(|x| !x.is_empty());
        let secret = Password::with_theme(&self.t)
            .with_prompt(if have_secret { "Secret key (empty = keep current)" } else { "Secret key" })
            .allow_empty_password(have_secret)
            .interact()?;
        if !secret.is_empty() {
            self.s3_secret = Some(secret);
            if self.cfg.s3.secret_key_file.is_none() {
                self.cfg.s3.secret_key_file = Some("/etc/secpipe/s3.secret".into());
            }
            self.cfg.s3.secret_key = None; // the file wins; an inline secret elsewhere is cancelled
        }
        Ok(())
    }

    fn heartbeat(&mut self) -> Result<()> {
        eprintln!("Optional: a URL pinged after every run, so you notice when runs stop (Sentry Cron Monitor, healthchecks.io, Uptime Kuma push…).");
        let url = self.text("Heartbeat URL (empty = off)", &self.cfg.heartbeat.url.clone().unwrap_or_default(), |s| {
            if s.is_empty() { Ok(()) } else { valid_http_url(s) }
        })?;
        self.cfg.heartbeat.url = (!url.is_empty()).then_some(url);
        if self.cfg.heartbeat.url.is_some() {
            let i = self.select("HTTP method", &["GET", "POST"], (self.cfg.heartbeat.method == HttpMethod::Post) as usize)?;
            self.cfg.heartbeat.method = if i == 1 { HttpMethod::Post } else { HttpMethod::Get };
        }
        self.dirty = true;
        Ok(())
    }

    fn checks(&mut self) -> Result<()> {
        let all = crate::checks::ALL;
        let labels: Vec<String> = all.iter().map(|c| format!("{:<10} {}", c.name, c.about)).collect();
        let on: Vec<bool> = all.iter().map(|c| *enabled_mut(&mut self.cfg, c.name)).collect();
        let picked = MultiSelect::with_theme(&self.t)
            .with_prompt("Checks to run (Space to tick, Enter to confirm)")
            .items(&labels)
            .defaults(&on)
            .interact_opt()?;
        let Some(picked) = picked else { return Ok(()) };
        for (i, c) in all.iter().enumerate() {
            *enabled_mut(&mut self.cfg, c.name) = picked.contains(&i);
        }
        self.dirty = true;

        loop {
            let enabled: Vec<&str> = all.iter().map(|c| c.name).filter(|n| *enabled_mut(&mut self.cfg, n)).collect();
            if enabled.is_empty() {
                return Ok(());
            }
            let mut items: Vec<String> = enabled.iter().map(|n| format!("Options: {n}")).collect();
            items.push("Done".into());
            let Some(i) = Select::with_theme(&self.t).with_prompt("Check options").items(&items).default(items.len() - 1).interact_opt()?
            else {
                return Ok(());
            };
            match enabled.get(i).copied() {
                Some("updates") => {
                    let u = self.cfg.checks.updates.clone();
                    self.cfg.checks.updates.reboot_warn_days = self.number("Warn when a reboot has been pending for (days)", u.reboot_warn_days, 0, 365)?;
                    self.cfg.checks.updates.stale_days = self.number("Warn when unattended-upgrades hasn't run for (days)", u.stale_days, 1, 365)?;
                }
                Some("ssh") => {
                    self.cfg.checks.ssh.allow_password_auth =
                        self.confirm("Accept SSH password authentication (don't report it)?", self.cfg.checks.ssh.allow_password_auth)?;
                }
                Some("network") => {
                    let n = self.cfg.checks.network.clone();
                    let opts = [
                        "require a host firewall (ufw / nftables / iptables drop policy)",
                        "report Docker-published ports that bypass ufw",
                        "require fail2ban when SSH accepts passwords",
                    ];
                    let sel = MultiSelect::with_theme(&self.t)
                        .with_prompt("Network rules")
                        .items(&opts)
                        .defaults(&[n.require_firewall, n.docker_bypass, n.require_fail2ban])
                        .interact()?;
                    self.cfg.checks.network.require_firewall = sel.contains(&0);
                    self.cfg.checks.network.docker_bypass = sel.contains(&1);
                    self.cfg.checks.network.require_fail2ban = sel.contains(&2);
                    let ports = self.list("Intentionally public ports, never reported (comma-separated)", &n.ignore_ports, |s| {
                        s.parse::<u16>().map_err(|_| format!("'{s}' is not a port"))
                    })?;
                    self.cfg.checks.network.ignore_ports = ports;
                }
                Some("disk") => {
                    let d = self.cfg.checks.disk.clone();
                    self.cfg.checks.disk.warn_pct = self.number("Warn when a filesystem is fuller than (%)", d.warn_pct, 1, 100)?;
                    self.cfg.checks.disk.inode_warn_pct = self.number("Warn when inode use is above (%)", d.inode_warn_pct, 1, 100)?;
                    self.cfg.checks.disk.ignore_mounts =
                        self.list("Mount points to ignore (comma-separated)", &d.ignore_mounts, |s| Ok(s.to_string()))?;
                }
                Some("processes") => {
                    let p = self.cfg.checks.processes.clone();
                    self.cfg.checks.processes.cpu_warn_pct =
                        self.number("CPU % (100 = one core) that triggers the busy-binary check", p.cpu_warn_pct, 1.0, 10000.0)?;
                    self.cfg.checks.processes.allow_exe = self.list(
                        "Executables never reported (exact paths or prefixes ending in *, comma-separated)",
                        &p.allow_exe,
                        |s| if s.starts_with('/') { Ok(s.to_string()) } else { Err(format!("'{s}' is not an absolute path")) },
                    )?;
                }
                Some("apps") => {
                    let a = self.cfg.checks.apps.clone();
                    self.cfg.checks.apps.discover = self.confirm(
                        &format!("Find projects automatically under {}?", a.roots.join(" ")),
                        a.discover,
                    )?;
                    self.cfg.checks.apps.paths = self.list(
                        "Extra project directories (comma-separated)",
                        &a.paths,
                        |s| if s.starts_with('/') { Ok(s.to_string()) } else { Err(format!("'{s}' is not an absolute path")) },
                    )?;
                    self.cfg.checks.apps.skip_paths = self.list(
                        "Directories never inspected (comma-separated)",
                        &a.skip_paths,
                        |s| if s.starts_with('/') { Ok(s.to_string()) } else { Err(format!("'{s}' is not an absolute path")) },
                    )?;
                    self.cfg.checks.apps.include_dev =
                        self.confirm("Include development dependencies (composer require-dev, npm devDependencies)?", a.include_dev)?;
                }
                _ => return Ok(()),
            }
        }
    }

    fn security_updates(&mut self) -> Result<()> {
        eprintln!(
            "Configures unattended-upgrades to install security updates only.\n\
             This changes apt settings right away (it is not part of Save)."
        );
        if !self.confirm("Configure security-only automatic updates now?", true)? {
            return Ok(());
        }
        let t = self.text("Automatic reboot time when an update needs one (HH:MM, empty = never)", "", |s| {
            let ok = s.is_empty()
                || s.split_once(':').is_some_and(|(h, m)| {
                    h.len() == 2 && m.len() == 2 && h.parse::<u8>().is_ok_and(|h| h < 24) && m.parse::<u8>().is_ok_and(|m| m < 60)
                });
            if ok { Ok(()) } else { Err("use HH:MM, e.g. 04:30".into()) }
        })?;
        if let Err(err) = crate::setup::updates((!t.is_empty()).then_some(t.as_str())) {
            eprintln!("failed: {err:#}");
        }
        eprintln!();
        Ok(())
    }

    // ---------- save ----------

    fn save(&mut self, path: &Path, ours: &Path) -> Result<()> {
        self.cfg.validate()?;
        if self.cfg.s3.enabled && self.s3_secret.is_none() && self.cfg.s3_secret().is_err() {
            bail!("S3 is enabled but has no secret key");
        }
        let want = toml::Table::try_from(&self.cfg)?;
        let base = toml::Table::try_from(&self.base)?;
        let delta = diff(&want, &base);

        if let (Some(secret), Some(file)) = (&self.s3_secret, &self.cfg.s3.secret_key_file) {
            write_file(file, format!("{secret}\n").as_bytes(), 0o600)?;
            eprintln!("wrote {} (mode 600)", file.display());
        }
        let body = format!(
            "# Written by `secpipe configure`; re-run it to change these settings.\n\
             # Holds only values that differ from config.toml and the other conf.d files.\n\
             # Hand edits are kept, comments are not.\n\n{}",
            toml::to_string_pretty(&delta)?
        );
        std::fs::create_dir_all(ours.parent().context("bad path")?)?;
        write_file(ours, body.as_bytes(), 0o640)?;
        eprintln!("saved {}", ours.display());
        self.dirty = false;

        // Anything still different was overridden by a later conf.d file.
        let now = Config::from_table(config::merged_table(&config::layer_files(path)?)?)?;
        let shadowed = diff(&want, &toml::Table::try_from(&now)?);
        if !shadowed.is_empty() {
            eprintln!("warning: these settings are overridden by a later conf.d file:");
            for k in leaf_keys(&shadowed, "") {
                eprintln!("  {k}");
            }
        }
        Ok(())
    }

    fn after_save(&self, path: &Path) -> Result<()> {
        let cfg = Config::load(path)?;
        eprintln!();
        if self.confirm("Run `secpipe doctor` now (config, connectivity, timers)?", true)? {
            let _ = crate::doctor(&cfg).map_err(|e| eprintln!("{e:#}"));
            eprintln!();
        }
        if cfg.sentry.dsn.is_some() && self.confirm("Send a test event to Sentry?", true)? {
            if let Err(e) = crate::test(&cfg) {
                eprintln!("test failed: {e:#}");
            }
        }
        if cfg.sentry.dsn.is_none() {
            eprintln!("No Sentry DSN set: findings are only kept in {}/last-*.json.", cfg.host.state_dir.display());
        }
        eprintln!("Done. Checks run daily ~07:00 and weekly on Sunday ~01:00. Try now: sudo secpipe run --dry-run");
        Ok(())
    }

    // ---------- summaries ----------

    fn host_summary(&self) -> String {
        format!("{} · {} · {}", self.cfg.host_name(), self.cfg.host.environment, format!("{:?}", self.cfg.host.profile).to_lowercase())
    }
    fn server_summary(&self) -> String {
        match &self.cfg.server.url {
            Some(u) => format!("enrolled · {u}"),
            None => "not enrolled".into(),
        }
    }
    fn sentry_summary(&self) -> String {
        match &self.cfg.sentry.dsn {
            Some(d) => format!("{} · ≥ {}", config::mask_dsn(d), self.cfg.sentry.min_severity.as_str()),
            None => "off".into(),
        }
    }
    fn s3_summary(&self) -> String {
        let s = &self.cfg.s3;
        if s.enabled { format!("{} → {}/{}", s.endpoint, s.bucket, s.prefix) } else { "off".into() }
    }
    fn heartbeat_summary(&self) -> String {
        match &self.cfg.heartbeat.url {
            Some(u) => {
                let host = url::Url::parse(u).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_default();
                format!("{} {host}", if self.cfg.heartbeat.method == HttpMethod::Post { "POST" } else { "GET" })
            }
            None => "off".into(),
        }
    }
    fn checks_summary(&self) -> String {
        let mut c = self.cfg.clone();
        let on: Vec<&str> = crate::checks::ALL.iter().map(|x| x.name).filter(|n| *enabled_mut(&mut c, n)).collect();
        if on.is_empty() { "none".into() } else { on.join(" ") }
    }

    // ---------- prompt helpers ----------

    fn text(&self, prompt: &str, initial: &str, check: impl Fn(&str) -> Result<(), String>) -> Result<String> {
        let v: String = Input::with_theme(&self.t)
            .with_prompt(prompt)
            .with_initial_text(initial)
            .allow_empty(true)
            .validate_with(|s: &String| check(s.trim()))
            .interact_text()?;
        Ok(v.trim().to_string())
    }

    fn number<N>(&self, prompt: &str, cur: N, min: N, max: N) -> Result<N>
    where
        N: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
    {
        let v = self.text(prompt, &cur.to_string(), |s| match s.parse::<N>() {
            Ok(n) if n >= min && n <= max => Ok(()),
            _ => Err(format!("enter a number from {min} to {max}")),
        })?;
        Ok(v.parse::<N>().ok().unwrap_or(cur))
    }

    fn list<T: std::fmt::Display>(&self, prompt: &str, cur: &[T], parse: impl Fn(&str) -> Result<T, String>) -> Result<Vec<T>> {
        let initial = cur.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ");
        let split = |s: &str| s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(&parse).collect::<Result<Vec<T>, String>>();
        let v = self.text(prompt, &initial, |s| split(s).map(|_| ()))?;
        split(&v).map_err(anyhow::Error::msg)
    }

    fn select(&self, prompt: &str, items: &[&str], cur: usize) -> Result<usize> {
        Ok(Select::with_theme(&self.t).with_prompt(prompt).items(items).default(cur).interact_opt()?.unwrap_or(cur))
    }

    fn confirm(&self, prompt: &str, default: bool) -> Result<bool> {
        Ok(Confirm::with_theme(&self.t).with_prompt(prompt).default(default).interact_opt()?.unwrap_or(default))
    }
}

fn enabled_mut<'a>(cfg: &'a mut Config, check: &str) -> &'a mut bool {
    let c = crate::checks::by_name(check).expect("name comes from checks::ALL");
    (c.enabled)(cfg)
}

fn updates_summary() -> &'static str {
    if Path::new(UU_FILE).exists() { "security-only (set up by secpipe)" } else { "not set up by secpipe" }
}

fn required(s: &str) -> Result<(), String> {
    if s.is_empty() { Err("required".into()) } else { Ok(()) }
}

fn valid_http_url(s: &str) -> Result<(), String> {
    match url::Url::parse(s) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => Ok(()),
        _ => Err("enter a full http(s):// URL".into()),
    }
}

/// Values in `want` that differ from `base`. Keys only `base` has (unset options) become "",
/// which loading treats as unset.
fn diff(want: &toml::Table, base: &toml::Table) -> toml::Table {
    let mut out = toml::Table::new();
    for (k, w) in want {
        match (w, base.get(k)) {
            (toml::Value::Table(wt), Some(toml::Value::Table(bt))) => {
                let d = diff(wt, bt);
                if !d.is_empty() {
                    out.insert(k.clone(), toml::Value::Table(d));
                }
            }
            (w, Some(b)) if w == b => {}
            (w, _) => {
                out.insert(k.clone(), w.clone());
            }
        }
    }
    for (k, b) in base {
        if !want.contains_key(k) && b.is_str() {
            out.insert(k.clone(), toml::Value::String(String::new()));
        }
    }
    out
}

fn leaf_keys(t: &toml::Table, prefix: &str) -> Vec<String> {
    t.iter()
        .flat_map(|(k, v)| {
            let key = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
            match v {
                toml::Value::Table(sub) => leaf_keys(sub, &key),
                _ => vec![key],
            }
        })
        .collect()
}

/// Atomic write (temp file + rename) with the given mode.
pub fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension("tmp-secpipe");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// dialoguer hides the cursor while a menu is open; make Ctrl-C leave the terminal usable.
fn restore_cursor_on_ctrl_c() {
    extern "C" fn on_sigint(_: nix::libc::c_int) {
        let msg = b"\x1b[?25h\naborted: nothing saved\n";
        // SAFETY: write(2) and _exit(2) are async-signal-safe.
        unsafe {
            nix::libc::write(2, msg.as_ptr().cast(), msg.len());
            nix::libc::_exit(130);
        }
    }
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
    let act = SigAction::new(SigHandler::Handler(on_sigint), SaFlags::empty(), SigSet::empty());
    // SAFETY: the handler only calls async-signal-safe functions.
    let _ = unsafe { sigaction(Signal::SIGINT, &act) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> toml::Table {
        toml::from_str(s).unwrap()
    }

    #[test]
    fn diff_keeps_only_changes_and_unsets() {
        let base = t("[a]\nx = 1\ny = 'keep'\nurl = 'http://h'\n[b]\nz = [1, 2]");
        let want = t("[a]\nx = 2\ny = 'keep'\n[b]\nz = [1, 2]");
        let d = diff(&want, &base);
        assert_eq!(d, t("[a]\nx = 2\nurl = ''"));
        assert_eq!(leaf_keys(&d, ""), vec!["a.url", "a.x"]);
    }

    #[test]
    fn diff_roundtrip_through_config() {
        let base = Config::from_table(t("[sentry]\ndsn = 'https://k@sentry.example.com/1'")).unwrap();
        let mut want = base.clone();
        want.sentry.dsn = None;
        want.checks.disk.warn_pct = 80;
        let d = diff(&toml::Table::try_from(&want).unwrap(), &toml::Table::try_from(&base).unwrap());
        let mut layers = toml::Table::try_from(&base).unwrap();
        for (k, v) in d {
            let toml::Value::Table(v) = v else { panic!() };
            layers.get_mut(&k).unwrap().as_table_mut().unwrap().extend(v);
        }
        let got = Config::from_table(layers).unwrap();
        assert!(got.sentry.dsn.is_none());
        assert_eq!(got.checks.disk.warn_pct, 80);
    }
}
