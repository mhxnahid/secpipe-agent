//! S3 uploads via presigned URLs (any S3-compatible store).
use crate::config::Config;
use anyhow::{bail, Context, Result};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::time::Duration;

pub struct S3<'a> {
    bucket: Bucket,
    creds: Credentials,
    prefix: String,
    agent: &'a ureq::Agent,
}

impl<'a> S3<'a> {
    pub fn new(cfg: &Config, agent: &'a ureq::Agent) -> Result<Self> {
        let s = &cfg.s3;
        let style = if s.path_style { UrlStyle::Path } else { UrlStyle::VirtualHost };
        let bucket = Bucket::new(url::Url::parse(&s.endpoint)?, style, s.bucket.clone(), s.region.clone())
            .context("s3 bucket config")?;
        let creds = Credentials::new(s.access_key.clone(), cfg.s3_secret()?);
        Ok(S3 { bucket, creds, prefix: s.prefix.trim_matches('/').to_string(), agent })
    }

    pub fn put(&self, key: &str, body: &[u8], content_type: &str) -> Result<()> {
        let url = self.bucket.put_object(Some(&self.creds), key).sign(Duration::from_secs(300));
        let r = self.agent.put(url.as_str()).header("Content-Type", content_type).send(body)?;
        let code = r.status().as_u16();
        if !(200..300).contains(&code) {
            let mut r = r;
            let body = r.body_mut().read_to_string().unwrap_or_default();
            bail!("PUT {key}: http {code}: {}", crate::util::truncate(&body, 300));
        }
        Ok(())
    }

    /// Upload a run report; returns the object key.
    pub fn upload_report(&self, host: &str, schedule: &str, json: &[u8]) -> Result<String> {
        let now = time::OffsetDateTime::now_utc();
        let fmt = time::macros::format_description!("[year]/[month]/[day]/[hour][minute][second]");
        let stamp = now.format(&fmt)?;
        let key = format!("{}/{host}/{stamp}-{schedule}.json", self.prefix);
        self.put(&key, json, "application/json")?;
        self.put(&format!("{}/{host}/latest-{schedule}.json", self.prefix), json, "application/json")?;
        Ok(key)
    }

    /// Connectivity + write-permission check (agents only get PutObject on their prefix).
    pub fn check(&self, host: &str) -> Result<String> {
        let key = format!("{}/{host}/doctor.txt", self.prefix);
        self.put(&key, format!("secpipe doctor {}\n", crate::util::now_rfc3339()).as_bytes(), "text/plain")?;
        Ok(key)
    }
}
