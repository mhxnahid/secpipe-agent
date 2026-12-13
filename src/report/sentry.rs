//! Minimal Sentry/GlitchTip client (store endpoint).
use crate::model::{Finding, Report};
use anyhow::{bail, Context, Result};

#[derive(Debug, Clone)]
pub struct Dsn {
    pub key: String,
    pub store_url: String,
    pub base_url: String,
}

impl Dsn {
    /// https://<key>@host[:port][/path]/<project_id>
    pub fn parse(dsn: &str) -> Result<Dsn> {
        let u = url::Url::parse(dsn).context("invalid DSN url")?;
        let key = u.username().to_string();
        if key.is_empty() {
            bail!("DSN has no public key");
        }
        let host = u.host_str().context("DSN has no host")?;
        let path = u.path().trim_end_matches('/');
        let (prefix, project) = path.rsplit_once('/').context("DSN has no project id")?;
        if project.is_empty() || !project.chars().all(|c| c.is_ascii_digit()) {
            bail!("DSN project id must be numeric");
        }
        let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
        let base_url = format!("{}://{host}{port}{prefix}", u.scheme());
        Ok(Dsn { key, store_url: format!("{base_url}/api/{project}/store/"), base_url })
    }
}

pub struct Sentry<'a> {
    pub dsn: Dsn,
    pub agent: &'a ureq::Agent,
}

impl Sentry<'_> {
    pub fn send(&self, report: &Report, f: &Finding) -> Result<u16> {
        let title = format!("[{}] {}", report.host, f.title);
        let details = crate::util::truncate(&f.details, 30_000);
        let event = serde_json::json!({
            "event_id": uuid::Uuid::new_v4().simple().to_string(),
            "timestamp": crate::util::now_rfc3339(),
            "level": f.severity.as_str(),
            "platform": "other",
            "logger": "secpipe",
            "server_name": report.host,
            "environment": report.environment,
            "release": format!("secpipe@{}", report.agent_version),
            "message": format!("{title}\n\n{details}"),
            "tags": {
                "check": f.check, "host": report.host, "os": report.os,
                "profile": report.profile, "schedule": report.schedule, "arch": report.arch,
            },
            "fingerprint": ["secpipe", report.host, f.check, f.key],
            "extra": { "details": details, "kernel": report.kernel },
        });
        self.post(&event)
    }

    pub fn post(&self, event: &serde_json::Value) -> Result<u16> {
        let auth = format!(
            "Sentry sentry_version=7, sentry_key={}, sentry_client=secpipe/{}",
            self.dsn.key,
            env!("CARGO_PKG_VERSION")
        );
        let r = self
            .agent
            .post(&self.dsn.store_url)
            .header("Content-Type", "application/json")
            .header("X-Sentry-Auth", &auth)
            .send(serde_json::to_vec(event)?.as_slice())?;
        Ok(r.status().as_u16())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dsn() {
        let d = Dsn::parse("https://abc@glitchtip.example.com/1").unwrap();
        assert_eq!(d.store_url, "https://glitchtip.example.com/api/1/store/");
        assert_eq!(d.key, "abc");
        let d = Dsn::parse("http://k@10.0.0.1:8000/sub/7").unwrap();
        assert_eq!(d.store_url, "http://10.0.0.1:8000/sub/api/7/store/");
        assert!(Dsn::parse("https://glitchtip.example.com/1").is_err());
    }
}
