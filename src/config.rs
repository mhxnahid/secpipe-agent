use crate::model::Severity;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG: &str = "/etc/secpipe/config.toml";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Small VMs (>= 1 GB RAM): cheap checks only, no full-disk scanning.
    #[default]
    Lite,
    /// Larger VMs: adds heavy scanners on the weekly schedule.
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub host: HostCfg,
    pub sentry: SentryCfg,
    pub s3: S3Cfg,
    pub heartbeat: HeartbeatCfg,
    pub server: ServerCfg,
    pub scan: ScanCfg,
    pub checks: ChecksCfg,
}

/// `secpipe scan`: on-demand project scan for development machines and CI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScanCfg {
    /// Directories searched when `secpipe scan` gets no path (`~` allowed). Empty: the current directory.
    pub roots: Vec<String>,
    /// Directory levels below each root searched for projects.
    pub max_depth: usize,
    /// Include development dependencies (they run on a development machine).
    pub include_dev: bool,
    /// Path prefixes never inspected (`~` allowed).
    pub skip_paths: Vec<String>,
    /// Finding keys never reported: exact, or `<type>/<name>` for a package in every project.
    pub ignore: Vec<String>,
    /// Match packages against vulnerability databases (secpipe server, else a local Trivy).
    pub vulns: bool,
    /// When enrolled with a secpipe server: let it match the packages and keep the result
    /// (shown in its UI). false: stay local, use Trivy.
    pub server: bool,
    /// Trivy binary (name on PATH, or a path).
    pub trivy: String,
    pub trivy_timeout_secs: u64,
}
impl Default for ScanCfg {
    fn default() -> Self {
        Self {
            roots: vec![],
            max_depth: 4,
            include_dev: true,
            skip_paths: vec![],
            ignore: vec![],
            vulns: true,
            server: true,
            trivy: "trivy".into(),
            trivy_timeout_secs: 600,
        }
    }
}

/// Per-user config file, used by `secpipe scan` when not root: `$XDG_CONFIG_HOME/secpipe/config.toml`.
pub fn user_config() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    let base = base.or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("secpipe/config.toml"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HostCfg {
    /// Defaults to the system hostname.
    pub name: Option<String>,
    pub environment: String,
    pub profile: Profile,
    pub state_dir: PathBuf,
}
impl Default for HostCfg {
    fn default() -> Self {
        Self { name: None, environment: "production".into(), profile: Profile::Lite, state_dir: "/var/lib/secpipe".into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SentryCfg {
    /// Sentry DSN. Env override: SECPIPE_SENTRY_DSN
    pub dsn: Option<String>,
    /// Findings below this level stay in the report only.
    pub min_severity: Severity,
    pub timeout_secs: u64,
}
impl Default for SentryCfg {
    fn default() -> Self {
        Self { dsn: None, min_severity: Severity::Warning, timeout_secs: 20 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct S3Cfg {
    pub enabled: bool,
    /// e.g. https://s3.example.com
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    /// Env override: SECPIPE_S3_ACCESS_KEY
    pub access_key: String,
    /// Prefer secret_key_file. Env override: SECPIPE_S3_SECRET_KEY
    pub secret_key: Option<String>,
    pub secret_key_file: Option<PathBuf>,
    pub prefix: String,
    pub path_style: bool,
}
impl Default for S3Cfg {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            bucket: "secpipe".into(),
            region: "us-east-1".into(),
            access_key: String::new(),
            secret_key: None,
            secret_key_file: Some("/etc/secpipe/s3.secret".into()),
            prefix: "reports".into(),
            path_style: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum HttpMethod {
    #[default]
    Get,
    Post,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct HeartbeatCfg {
    /// Pinged after every run (Sentry Cron Monitor, healthchecks.io, Uptime Kuma push, …).
    pub url: Option<String>,
    pub method: HttpMethod,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerCfg {
    /// secpipe server base URL (central collector). Written by `secpipe enroll`.
    pub url: Option<String>,
    /// Host token from enrollment. Prefer token_file. Env override: SECPIPE_SERVER_TOKEN
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
    /// Reports kept for re-sending while the server is unreachable.
    pub outbox_max: usize,
}
impl Default for ServerCfg {
    fn default() -> Self {
        Self { url: None, token: None, token_file: Some("/etc/secpipe/server.token".into()), outbox_max: 30 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ChecksCfg {
    pub updates: UpdatesCfg,
    pub ssh: SshCfg,
    pub network: NetworkCfg,
    pub disk: DiskCfg,
    pub processes: ProcessesCfg,
    pub apps: AppsCfg,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpdatesCfg {
    pub enabled: bool,
    pub reboot_warn_days: u64,
    pub stale_days: u64,
}
impl Default for UpdatesCfg {
    fn default() -> Self {
        Self { enabled: true, reboot_warn_days: 3, stale_days: 3 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SshCfg {
    pub enabled: bool,
    /// Accepted PermitRootLogin values.
    pub allowed_root_login: Vec<String>,
    pub allow_password_auth: bool,
}
impl Default for SshCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            allowed_root_login: vec!["no".into(), "prohibit-password".into(), "without-password".into(), "forced-commands-only".into()],
            allow_password_auth: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkCfg {
    pub enabled: bool,
    /// Warn when no host firewall (ufw / nftables / iptables drop policy) is active.
    pub require_firewall: bool,
    /// Flag Docker-published ports that bypass ufw.
    pub docker_bypass: bool,
    /// Warn when SSH is reachable with password auth but fail2ban is not running.
    pub require_fail2ban: bool,
    /// Ports intentionally exposed (never reported).
    pub ignore_ports: Vec<u16>,
}
impl Default for NetworkCfg {
    fn default() -> Self {
        Self { enabled: true, require_firewall: true, docker_bypass: true, require_fail2ban: true, ignore_ports: vec![] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DiskCfg {
    pub enabled: bool,
    pub warn_pct: u8,
    pub inode_warn_pct: u8,
    pub ignore_mounts: Vec<String>,
}
impl Default for DiskCfg {
    fn default() -> Self {
        Self { enabled: true, warn_pct: 90, inode_warn_pct: 90, ignore_mounts: vec![] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProcessesCfg {
    pub enabled: bool,
    /// Executables running from here are reported.
    pub suspicious_dirs: Vec<String>,
    /// Substrings (lowercase) in process name / exe / cmdline that indicate a miner.
    pub miner_names: Vec<String>,
    /// Remote ports typical for mining pools.
    pub pool_ports: Vec<u16>,
    pub cpu_sample_secs: u64,
    /// Per-process CPU % (100 = one core) that triggers a check for unpackaged busy binaries.
    pub cpu_warn_pct: f64,
    /// Exe paths (exact, or prefix ending with '*') never reported.
    pub allow_exe: Vec<String>,
}
impl Default for ProcessesCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            suspicious_dirs: ["/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/dev/mqueue"].map(String::from).to_vec(),
            miner_names: [
                "xmrig", "xmr-stak", "minerd", "cpuminer", "ccminer", "kdevtmpfsi", "kinsing", "t-rex", "nbminer",
                "lolminer", "phoenixminer", "nanominer", "srbminer", "teamredminer", "cryptonight", "stratum+tcp",
                "stratum+ssl", "randomx", "nicehash", "moneroocean", "c3pool", "supportxmr",
            ]
            .map(String::from)
            .to_vec(),
            pool_ports: vec![3333, 4444, 5555, 7777, 14433, 14444, 45560, 45700],
            cpu_sample_secs: 5,
            cpu_warn_pct: 90.0,
            allow_exe: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AppsCfg {
    pub enabled: bool,
    /// Project directories always inspected (in addition to discovered ones).
    pub paths: Vec<String>,
    /// Look for projects under `roots`.
    pub discover: bool,
    pub roots: Vec<String>,
    /// Directory levels below each root searched for projects.
    pub max_depth: usize,
    /// Include development dependencies (composer packages-dev, npm dev, Pipfile develop).
    pub include_dev: bool,
    /// Path prefixes never inspected.
    pub skip_paths: Vec<String>,
    /// Finding keys never reported (exact, e.g. "env-readable:/var/www/app").
    pub ignore: Vec<String>,
}
impl Default for AppsCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: vec![],
            discover: true,
            roots: ["/var/www", "/srv", "/opt", "/home"].map(String::from).to_vec(),
            max_depth: 4,
            include_dev: false,
            skip_paths: vec![],
            ignore: vec![],
        }
    }
}

/// `conf.d` directory that belongs to a config file.
pub fn conf_dir(path: &Path) -> PathBuf {
    path.parent().unwrap_or(Path::new("/")).join("conf.d")
}

/// Config files in merge order: the main file (when present), then `conf.d/*.toml` sorted.
pub fn layer_files(path: &Path) -> Result<Vec<PathBuf>> {
    let mut files = vec![];
    if path.exists() {
        files.push(path.to_path_buf());
    } else if path != Path::new(DEFAULT_CONFIG) && user_config().as_deref() != Some(path) {
        bail!("config file {} not found", path.display());
    }
    if let Ok(rd) = std::fs::read_dir(conf_dir(path)) {
        let mut d: Vec<PathBuf> =
            rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect();
        d.sort();
        files.extend(d);
    }
    Ok(files)
}

/// Deep-merge the given files in order.
pub fn merged_table(files: &[PathBuf]) -> Result<toml::Table> {
    let mut merged = toml::Table::new();
    for f in files {
        merge(&mut merged, read_table(f)?);
    }
    Ok(merged)
}

impl Config {
    /// Load base file, then merge `<dir>/conf.d/*.toml` (sorted), then env overrides.
    pub fn load(path: &Path) -> Result<Config> {
        let mut cfg = Config::from_table(merged_table(&layer_files(path)?)?)?;
        if let Ok(v) = std::env::var("SECPIPE_SENTRY_DSN") {
            cfg.sentry.dsn = Some(v);
        }
        if let Ok(v) = std::env::var("SECPIPE_S3_ACCESS_KEY") {
            cfg.s3.access_key = v;
        }
        if let Ok(v) = std::env::var("SECPIPE_S3_SECRET_KEY") {
            cfg.s3.secret_key = Some(v);
        }
        if let Ok(v) = std::env::var("SECPIPE_SERVER_TOKEN") {
            cfg.server.token = Some(v);
        }
        cfg.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Defaults + the given (merged) table, without env overrides or validation.
    pub fn from_table(t: toml::Table) -> Result<Config> {
        let mut cfg: Config = toml::Value::Table(t).try_into().context("invalid configuration")?;
        cfg.normalize();
        Ok(cfg)
    }

    /// An empty string means "not set", so a later layer can unset an earlier one.
    fn normalize(&mut self) {
        fn none_if_empty<T: AsRef<std::ffi::OsStr>>(o: &mut Option<T>) {
            if o.as_ref().is_some_and(|v| v.as_ref().is_empty()) {
                *o = None;
            }
        }
        none_if_empty(&mut self.host.name);
        none_if_empty(&mut self.sentry.dsn);
        none_if_empty(&mut self.s3.secret_key);
        none_if_empty(&mut self.s3.secret_key_file);
        none_if_empty(&mut self.heartbeat.url);
        none_if_empty(&mut self.server.url);
        none_if_empty(&mut self.server.token);
        none_if_empty(&mut self.server.token_file);
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(dsn) = &self.sentry.dsn {
            crate::report::sentry::Dsn::parse(dsn).context("sentry.dsn")?;
        }
        if self.s3.enabled {
            if self.s3.endpoint.is_empty() || self.s3.access_key.is_empty() {
                bail!("s3.enabled requires s3.endpoint and s3.access_key");
            }
            url::Url::parse(&self.s3.endpoint).context("s3.endpoint")?;
        }
        if let Some(u) = &self.heartbeat.url {
            url::Url::parse(u).context("heartbeat.url")?;
        }
        if let Some(u) = &self.server.url {
            url::Url::parse(u).context("server.url")?;
        }
        Ok(())
    }

    pub fn host_name(&self) -> String {
        self.host.name.clone().unwrap_or_else(crate::util::hostname)
    }

    pub fn s3_secret(&self) -> Result<String> {
        if let Some(s) = &self.s3.secret_key {
            return Ok(s.clone());
        }
        let f = self.s3.secret_key_file.as_ref().context("s3: no secret_key or secret_key_file")?;
        Ok(std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?.trim().to_string())
    }

    pub fn server_token(&self) -> Result<String> {
        if let Some(t) = &self.server.token {
            return Ok(t.clone());
        }
        let f = self.server.token_file.as_ref().context("server: no token or token_file")?;
        Ok(std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?.trim().to_string())
    }

    /// Effective config with secrets masked, for `secpipe config`.
    pub fn redacted(&self) -> Config {
        let mut c = self.clone();
        c.sentry.dsn = c.sentry.dsn.as_deref().map(mask_dsn);
        if c.s3.secret_key.is_some() {
            c.s3.secret_key = Some("***".into());
        }
        if c.server.token.is_some() {
            c.server.token = Some("***".into());
        }
        c
    }
}

/// `https://key@host/1` → `https://***@host/1`
pub fn mask_dsn(d: &str) -> String {
    match d.split_once('@') {
        Some((scheme_key, rest)) => {
            let scheme = scheme_key.split("://").next().unwrap_or("https");
            format!("{scheme}://***@{rest}")
        }
        None => "***".into(),
    }
}

fn read_table(p: &Path) -> Result<toml::Table> {
    let s = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
    toml::from_str(&s).with_context(|| format!("parsing {}", p.display()))
}

/// Deep merge: tables merge recursively, everything else is replaced.
fn merge(base: &mut toml::Table, over: toml::Table) {
    for (k, v) in over {
        match (base.get_mut(&k), v) {
            (Some(toml::Value::Table(b)), toml::Value::Table(o)) => merge(b, o),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_merge() {
        let mut a: toml::Table = toml::from_str("[checks.disk]\nwarn_pct = 80\n[host]\nprofile='full'").unwrap();
        merge(&mut a, toml::from_str("[checks.disk]\ninode_warn_pct = 70").unwrap());
        let c: Config = toml::Value::Table(a).try_into().unwrap();
        assert_eq!(c.checks.disk.warn_pct, 80);
        assert_eq!(c.checks.disk.inode_warn_pct, 70);
        assert_eq!(c.host.profile, Profile::Full);
        assert!(c.checks.processes.enabled);
    }

    #[test]
    fn empty_string_unsets() {
        let t: toml::Table = toml::from_str("[sentry]\ndsn = ''\n[heartbeat]\nurl = ''").unwrap();
        let c = Config::from_table(t).unwrap();
        assert!(c.sentry.dsn.is_none() && c.heartbeat.url.is_none());
    }

    #[test]
    fn unknown_keys_rejected() {
        let t: toml::Table = toml::from_str("[checks.disk]\nwarn_pc = 80").unwrap();
        assert!(toml::Value::Table(t).try_into::<Config>().is_err());
    }
}
