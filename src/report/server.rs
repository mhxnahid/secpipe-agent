//! Reporting to a secpipe server (central collector): enrollment, report upload and an
//! outbox so reports survive while the server is unreachable.
//!
//! Protocol (JSON over HTTPS):
//!   POST <url>/api/v1/enroll   {token, machine_id, hostname, name?, os, kernel, arch, agent_version}
//!                              → {host, client, token}
//!   POST <url>/api/v1/report   Authorization: Bearer <host token>, body: report JSON
//!   POST <url>/api/v1/scan     Authorization: Bearer <host token>, body: `secpipe scan` result
//!                              → {vulnerable: [{type, name, version, advisories: [...]}]}
//!   Replies to report and scan may name the agent version the server wants this host to
//!   run: {"agent": {"version": "1.2.3"}} (see `selfupdate.rs`).
//!   GET  <url>/api/v1/whoami   Authorization: Bearer <host token> → {host, client}
use crate::config::Config;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

pub enum Delivery {
    /// Accepted; the reply's `agent.version`, if the server wants another version.
    Sent(Option<String>),
    /// The server refused it (bad token, invalid report): retrying won't help.
    Rejected(String),
    /// Network problem or server error: keep it for later.
    Failed(String),
}

pub struct Server<'a> {
    pub url: String,
    token: String,
    agent: &'a ureq::Agent,
}

impl<'a> Server<'a> {
    /// `None` when no server is configured.
    pub fn new(cfg: &Config, agent: &'a ureq::Agent) -> Result<Option<Self>> {
        let Some(url) = &cfg.server.url else { return Ok(None) };
        let token = cfg.server_token().context("server token (run `secpipe enroll` again)")?;
        Ok(Some(Server { url: url.trim_end_matches('/').to_string(), token, agent }))
    }

    pub fn send(&self, body: &[u8]) -> Delivery {
        let r = self
            .agent
            .post(format!("{}/api/v1/report", self.url))
            .header("Authorization", &format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .send(body);
        match r {
            Ok(mut r) => {
                let code = r.status().as_u16();
                let text = r.body_mut().read_to_string().unwrap_or_default();
                match code {
                    200..=299 => Delivery::Sent(wanted_version(&text)),
                    408 | 429 => Delivery::Failed(format!("http {code}")),
                    400..=499 => Delivery::Rejected(format!("http {code}: {}", error_text(&text))),
                    _ => Delivery::Failed(format!("http {code}")),
                }
            }
            Err(e) => Delivery::Failed(e.to_string()),
        }
    }

    /// Upload a `secpipe scan` result; the answer lists the vulnerable packages.
    pub fn scan(&self, body: &[u8]) -> Result<serde_json::Value> {
        let mut r = self
            .agent
            .post(format!("{}/api/v1/scan", self.url))
            .header("Authorization", &format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .send(body)
            .with_context(|| format!("connecting to {}", self.url))?;
        let code = r.status().as_u16();
        let text = r.body_mut().with_config().limit(64 * 1024 * 1024).read_to_string().unwrap_or_default();
        match code {
            200 => serde_json::from_str(&text).context("scan response"),
            404 => bail!("the server does not support `secpipe scan` yet (http 404)"),
            _ => bail!("http {code}: {}", error_text(&text)),
        }
    }

    /// (client, host) this token belongs to.
    pub fn whoami(&self) -> Result<(String, String)> {
        let mut r = self.agent.get(format!("{}/api/v1/whoami", self.url)).header("Authorization", &format!("Bearer {}", self.token)).call()?;
        let code = r.status().as_u16();
        let text = r.body_mut().read_to_string().unwrap_or_default();
        if code != 200 {
            bail!("http {code}: {}", error_text(&text));
        }
        let v: serde_json::Value = serde_json::from_str(&text)?;
        Ok((v["client"].as_str().unwrap_or_default().to_string(), v["host"].as_str().unwrap_or_default().to_string()))
    }
}

/// `{"agent": {"version": "1.2.3"}}` in a server reply.
pub fn wanted_version(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v["agent"]["version"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

fn error_text(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"].as_str().map(String::from))
        .unwrap_or_else(|| crate::util::truncate(body, 200))
}

pub struct Enrolled {
    pub host: String,
    pub client: String,
    pub token: String,
}

/// Stable machine identifier: /etc/machine-id; on macOS the hardware UUID.
fn machine_id() -> Option<String> {
    let from_file = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
    from_file.or_else(|| {
        let out = crate::util::run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"], std::time::Duration::from_secs(10))?;
        parse_ioreg_uuid(&out.stdout)
    })
}

/// `    "IOPlatformUUID" = "ABCD-…"` → the value.
fn parse_ioreg_uuid(s: &str) -> Option<String> {
    let line = s.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let v = line.split('=').nth(1)?.trim().trim_matches('"');
    (v.len() >= 8).then(|| v.to_string())
}

/// `kind`: "server" (scheduled host checks) or "workstation" (uploads `secpipe scan` results).
pub fn enroll(agent: &ureq::Agent, url: &str, enroll_token: &str, name: Option<&str>, kind: &str) -> Result<Enrolled> {
    let machine_id = machine_id().context("no machine id (/etc/machine-id): can't identify this machine")?;
    let (id, ver, _) = crate::util::os_release();
    let body = serde_json::json!({
        "token": enroll_token.trim(),
        "machine_id": machine_id,
        "hostname": crate::util::hostname(),
        "name": name,
        "os": format!("{id}-{ver}"),
        "kernel": crate::util::kernel_release(),
        "arch": std::env::consts::ARCH,
        "agent_version": env!("CARGO_PKG_VERSION"),
        "kind": kind,
    });
    let mut r = agent
        .post(format!("{}/api/v1/enroll", url.trim_end_matches('/')))
        .header("Content-Type", "application/json")
        .send(serde_json::to_vec(&body)?.as_slice())
        .with_context(|| format!("connecting to {url}"))?;
    let code = r.status().as_u16();
    let text = r.body_mut().read_to_string().unwrap_or_default();
    if code != 200 {
        bail!("enroll failed: http {code}: {}", error_text(&text));
    }
    let v: serde_json::Value = serde_json::from_str(&text).context("enroll response")?;
    let s = |k: &str| v[k].as_str().map(String::from).with_context(|| format!("enroll response has no {k}"));
    Ok(Enrolled { host: s("host")?, client: s("client")?, token: s("token")? })
}

/// Reports waiting to be sent, oldest first: `<state_dir>/outbox/<unix>-<schedule>.json`.
pub struct Outbox {
    dir: PathBuf,
    max: usize,
}

impl Outbox {
    pub fn new(state_dir: &Path, max: usize) -> Self {
        Outbox { dir: state_dir.join("outbox"), max: max.max(1) }
    }

    pub fn pending(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect())
            .unwrap_or_default();
        v.sort();
        v
    }

    pub fn push(&self, schedule: &str, body: &[u8]) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        std::fs::write(self.dir.join(format!("{ts:015}-{schedule}.json")), body)?;
        let p = self.pending();
        for old in p.iter().take(p.len().saturating_sub(self.max)) {
            let _ = std::fs::remove_file(old);
        }
        Ok(())
    }
}

/// Send queued reports, then this one. Unsent reports stay in the outbox for the next run.
/// Send queued reports, then this one. Ok((message, version the server wants)).
pub fn deliver(server: &Server, outbox: &Outbox, schedule: &str, body: &[u8]) -> Result<(String, Option<String>)> {
    let mut flushed = 0;
    for f in outbox.pending() {
        let Ok(queued) = std::fs::read(&f) else { continue };
        match server.send(&queued) {
            Delivery::Sent(_) => {
                let _ = std::fs::remove_file(&f);
                flushed += 1;
            }
            Delivery::Rejected(e) => {
                eprintln!("server: dropped queued report {} ({e})", f.display());
                let _ = std::fs::remove_file(&f);
            }
            Delivery::Failed(e) => {
                outbox.push(schedule, body)?;
                bail!("{} unreachable ({e}); report queued, {} waiting in the outbox", server.url, outbox.pending().len());
            }
        }
    }
    match server.send(body) {
        Delivery::Sent(wanted) => Ok((if flushed > 0 { format!("report sent (+{flushed} queued)") } else { "report sent".into() }, wanted)),
        Delivery::Rejected(e) => bail!("rejected: {e}"),
        Delivery::Failed(e) => {
            outbox.push(schedule, body)?;
            bail!("{} unreachable ({e}); report queued, {} waiting in the outbox", server.url, outbox.pending().len())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wanted() {
        assert_eq!(wanted_version(r#"{"ok":true,"agent":{"version":"0.5.1"}}"#).as_deref(), Some("0.5.1"));
        assert_eq!(wanted_version(r#"{"ok":true}"#), None);
        assert_eq!(wanted_version(r#"{"agent":{"version":""}}"#), None);
        assert_eq!(wanted_version("not json"), None);
    }

    #[test]
    fn ioreg_uuid() {
        let out = "+-o Root\n  {\n    \"IOPlatformSerialNumber\" = \"X\"\n    \"IOPlatformUUID\" = \"0A1B2C3D-0000-1111-2222-333344445555\"\n  }\n";
        assert_eq!(parse_ioreg_uuid(out).as_deref(), Some("0A1B2C3D-0000-1111-2222-333344445555"));
        assert_eq!(parse_ioreg_uuid("nothing"), None);
    }

    #[test]
    fn outbox_keeps_newest() {
        let dir = std::env::temp_dir().join(format!("secpipe-outbox-test-{}", std::process::id()));
        let o = Outbox::new(&dir, 3);
        for i in 0..5 {
            o.push("daily", format!("{{\"n\":{i}}}").as_bytes()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let p = o.pending();
        assert_eq!(p.len(), 3);
        assert_eq!(std::fs::read_to_string(&p[0]).unwrap(), "{\"n\":2}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
