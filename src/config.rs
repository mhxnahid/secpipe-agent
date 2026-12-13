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
    pub checks: ChecksCfg,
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ChecksCfg {
    pub updates: UpdatesCfg,
    pub ssh: SshCfg,
    pub network: NetworkCfg,
    pub disk: DiskCfg,
    pub processes: ProcessesCfg,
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

impl Config {
    /// Load base file, then merge `<dir>/conf.d/*.toml` (sorted), then env overrides.
    pub fn load(path: &Path) -> Result<Config> {
        let mut merged = toml::Table::new();
        if path.exists() {
            merge(&mut merged, read_table(path)?);
        } else if path != Path::new(DEFAULT_CONFIG) {
            bail!("config file {} not found", path.display());
        }
        if let Some(dir) = path.parent().map(|d| d.join("conf.d")) {
            if let Ok(rd) = std::fs::read_dir(&dir) {
                let mut files: Vec<PathBuf> =
                    rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect();
                files.sort();
                for f in files {
                    merge(&mut merged, read_table(&f)?);
                }
            }
        }
        let mut cfg: Config = toml::Value::Table(merged).try_into().context("invalid configuration")?;
        if let Ok(v) = std::env::var("SECPIPE_SENTRY_DSN") {
            cfg.sentry.dsn = Some(v);
        }
        if let Ok(v) = std::env::var("SECPIPE_S3_ACCESS_KEY") {
            cfg.s3.access_key = v;
        }
        if let Ok(v) = std::env::var("SECPIPE_S3_SECRET_KEY") {
            cfg.s3.secret_key = Some(v);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if let Some(dsn) = &self.sentry.dsn {
            crate::report::sentry::Dsn::parse(dsn).context("sentry.dsn")?;
        }
        if self.s3.enabled {
            if self.s3.endpoint.is_empty() || self.s3.access_key.is_empty() {
                bail!("s3.enabled requires s3.endpoint and s3.access_key");
            }
            url::Url::parse(&self.s3.endpoint).context("s3.endpoint")?;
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

    /// Effective config with secrets masked, for `secpipe config`.
    pub fn redacted(&self) -> Config {
        let mut c = self.clone();
        if let Some(d) = &c.sentry.dsn {
            c.sentry.dsn = Some(match d.split_once('@') {
                Some((scheme_key, rest)) => {
                    let scheme = scheme_key.split("://").next().unwrap_or("https");
                    format!("{scheme}://***@{rest}")
                }
                None => "***".into(),
            });
        }
        if c.s3.secret_key.is_some() {
            c.s3.secret_key = Some("***".into());
        }
        c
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
    fn unknown_keys_rejected() {
        let t: toml::Table = toml::from_str("[checks.disk]\nwarn_pc = 80").unwrap();
        assert!(toml::Value::Table(t).try_into::<Config>().is_err());
    }
}
