pub mod s3;
pub mod sentry;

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

pub fn heartbeat(agent: &ureq::Agent, url: &str) -> anyhow::Result<u16> {
    let r = agent.post(url).send_empty()?;
    Ok(r.status().as_u16())
}
