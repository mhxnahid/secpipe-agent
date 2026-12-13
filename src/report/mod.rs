pub mod s3;
pub mod sentry;
pub mod server;

use std::time::Duration;

#[allow(deprecated)] // ring provider: no post-quantum KX, fine for this use
pub fn http_agent(timeout_secs: u64) -> ureq::Agent {
    let _ = rustls::crypto::ring::default_provider().install_default();
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .http_status_as_error(false)
        .user_agent(concat!("secpipe/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

pub fn heartbeat(agent: &ureq::Agent, cfg: &crate::config::HeartbeatCfg) -> anyhow::Result<u16> {
    let url = cfg.url.as_deref().unwrap_or_default();
    let r = match cfg.method {
        crate::config::HttpMethod::Get => agent.get(url).call()?,
        crate::config::HttpMethod::Post => agent.post(url).send_empty()?,
    };
    Ok(r.status().as_u16())
}
