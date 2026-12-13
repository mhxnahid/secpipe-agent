//! Minimal Sentry client: one event per finding via the envelope endpoint.
use crate::model::{Finding, Report};
use anyhow::{bail, Context, Result};

#[derive(Debug, Clone)]
pub struct Dsn {
    pub raw: String,
    pub key: String,
    pub project: String,
    /// scheme://host[:port][/path-prefix]
    pub base_url: String,
    pub envelope_url: String,
}

impl Dsn {
    /// https://<public-key>@<host>[:port][/path]/<project-id>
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
        Ok(Dsn {
            raw: dsn.to_string(),
            key,
            project: project.to_string(),
            envelope_url: format!("{base_url}/api/{project}/envelope/"),
            base_url,
        })
    }

    fn auth_header(&self) -> String {
        format!("Sentry sentry_version=7, sentry_key={}, sentry_client=secpipe/{}", self.key, env!("CARGO_PKG_VERSION"))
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
            "message": { "formatted": format!("{title}\n\n{details}") },
            "tags": {
                "check": f.check, "host": report.host, "os": report.os,
                "profile": report.profile, "schedule": report.schedule, "arch": report.arch,
            },
            "fingerprint": ["secpipe", report.host, f.check, f.key],
            "extra": { "details": details, "kernel": report.kernel },
        });
        self.post_event(&event)
    }

    /// POST one event as a Sentry envelope.
    pub fn post_event(&self, event: &serde_json::Value) -> Result<u16> {
        let body = envelope(&self.dsn, event)?;
        let r = self
            .agent
            .post(&self.dsn.envelope_url)
            .header("Content-Type", "application/x-sentry-envelope")
            .header("X-Sentry-Auth", &self.dsn.auth_header())
            .send(body.as_slice())?;
        Ok(r.status().as_u16())
    }
}

/// Envelope: header line, item header line, payload — newline separated.
fn envelope(dsn: &Dsn, event: &serde_json::Value) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(event)?;
    let header = serde_json::json!({
        "event_id": event["event_id"],
        "sent_at": crate::util::now_rfc3339(),
        "dsn": dsn.raw,
    });
    let item = serde_json::json!({ "type": "event", "length": payload.len(), "content_type": "application/json" });
    let mut out = serde_json::to_vec(&header)?;
    out.push(b'\n');
    out.extend(serde_json::to_vec(&item)?);
    out.push(b'\n');
    out.extend(payload);
    out.push(b'\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsn() {
        let d = Dsn::parse("https://abc@o0.ingest.sentry.io/123").unwrap();
        assert_eq!(d.envelope_url, "https://o0.ingest.sentry.io/api/123/envelope/");
        assert_eq!(d.key, "abc");
        let d = Dsn::parse("http://k@10.0.0.1:8000/sub/7").unwrap();
        assert_eq!(d.envelope_url, "http://10.0.0.1:8000/sub/api/7/envelope/");
        assert!(Dsn::parse("https://o0.ingest.sentry.io/123").is_err());
        assert!(Dsn::parse("https://k@o0.ingest.sentry.io/abc").is_err());
    }

    #[test]
    fn envelope_format() {
        let d = Dsn::parse("https://abc@o0.ingest.sentry.io/123").unwrap();
        let ev = serde_json::json!({"event_id": "0123456789abcdef0123456789abcdef", "message": "hi"});
        let body = String::from_utf8(envelope(&d, &ev).unwrap()).unwrap();
        let lines: Vec<&str> = body.trim_end().split('\n').collect();
        assert_eq!(lines.len(), 3);
        let h: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(h["event_id"], "0123456789abcdef0123456789abcdef");
        let item: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(item["type"], "event");
        assert_eq!(item["length"].as_u64().unwrap() as usize, lines[2].len());
    }
}
