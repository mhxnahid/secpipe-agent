use super::Ctx;
use crate::model::{Outcome, Severity::*};
use crate::util::{age_days, read, run as sh, version_cmp};
use std::path::Path;
use std::time::Duration;

const UU_LOG: &str = "/var/log/unattended-upgrades/unattended-upgrades.log";
const UU_ENABLE: &str = "/etc/apt/apt.conf.d/20auto-upgrades";

pub fn run(ctx: &Ctx) -> anyhow::Result<Outcome> {
    let cfg = &ctx.cfg.checks.updates;
    if crate::util::which("apt-get").is_none() {
        return Ok(Outcome::skip("not an apt-based system"));
    }
    let mut o = Outcome::default();

    // --- unattended-upgrades enabled?
    let installed = crate::util::which("unattended-upgrade").is_some();
    let periodic = sh("apt-config", &["dump"], Duration::from_secs(20))
        .map(|r| r.stdout.lines().any(|l| l.trim() == r#"APT::Periodic::Unattended-Upgrade "1";"#))
        .unwrap_or(false);
    let enabled = installed && periodic;
    o.set("unattended_upgrades_enabled", enabled);
    if !enabled {
        o.add(
            "uu-disabled",
            Warning,
            "Automatic security updates are disabled",
            format!(
                "unattended-upgrades installed: {installed}, APT::Periodic::Unattended-Upgrade=1: {periodic}\n\
                 Fix: secpipe setup updates"
            ),
        );
    }

    // --- has it run recently / any errors?
    let log = Path::new(UU_LOG);
    let log_age = age_days(log);
    o.set("unattended_upgrades_log_age_days", log_age);
    match log_age {
        None if enabled => {
            let fresh = age_days(Path::new(UU_ENABLE)).is_some_and(|d| d < 2);
            if !fresh {
                o.add("uu-never-ran", Warning, "unattended-upgrades has never run", format!("{UU_LOG} does not exist"));
            }
        }
        Some(d) if enabled && d >= cfg.stale_days => {
            let timer = sh("systemctl", &["status", "apt-daily-upgrade.timer", "--no-pager"], Duration::from_secs(10))
                .map(|r| r.stdout)
                .unwrap_or_default();
            o.add("uu-stale", Warning, format!("unattended-upgrades has not run for {d} days"), timer);
        }
        _ => {}
    }
    if let Some(text) = read(log) {
        let yesterday = (time::OffsetDateTime::now_utc() - time::Duration::days(1)).date().to_string();
        let errors: Vec<&str> = text
            .lines()
            .filter(|l| l.get(..10).is_some_and(|d| d >= yesterday.as_str()))
            .filter(|l| {
                l.contains(" ERROR ") || l.contains(" CRITICAL ") || l.contains("Traceback") || l.contains("dpkg returned an error")
            })
            .collect();
        if !errors.is_empty() {
            let tail = errors[errors.len().saturating_sub(30)..].join("\n");
            o.add("uu-errors", Error, "Security updates failed", tail);
        }
    }

    // --- security updates pending?
    if let Some(r) = sh("apt-get", &["-s", "-o", "Debug::NoLocking=1", "upgrade"], Duration::from_secs(120)) {
        let pending: Vec<String> = r
            .stdout
            .lines()
            .filter(|l| l.starts_with("Inst ") && l.contains("-security"))
            .filter_map(|l| l.split_whitespace().nth(1).map(String::from))
            .collect();
        o.set("pending_security_updates", &pending);
        let overdue = !enabled || log_age.is_some_and(|d| d >= 2);
        if !pending.is_empty() && overdue {
            o.add(
                "pending",
                Warning,
                format!("{} security update(s) pending", pending.len()),
                pending.join(" "),
            );
        }
    }

    // --- reboot / kernel
    let rr = Path::new("/var/run/reboot-required");
    let running = crate::util::kernel_release();
    o.set("kernel_running", &running);
    if let Some(d) = age_days(rr) {
        o.set("reboot_required_days", d);
        if d >= cfg.reboot_warn_days {
            let pkgs = read("/var/run/reboot-required.pkgs").unwrap_or_default();
            o.add("reboot", Warning, format!("Reboot pending for {d} days"), pkgs);
        }
    } else if let Some(newest) = newest_installed_kernel() {
        o.set("kernel_newest_installed", &newest);
        if version_cmp(&newest, &running) == std::cmp::Ordering::Greater {
            o.add(
                "kernel",
                Warning,
                format!("Running kernel {running}, newer {newest} installed"),
                "Reboot to activate kernel security fixes.",
            );
        }
    }

    // --- secpipe's own automatic update (secpipe-update.service), last 8 days
    if let Some(st) = crate::selfupdate::read_status(&ctx.cfg.host.state_dir).filter(|s| !s.ok) {
        let recent = time::OffsetDateTime::parse(&st.at, &time::format_description::well_known::Rfc3339)
            .is_ok_and(|t| time::OffsetDateTime::now_utc() - t < time::Duration::days(8));
        if recent && st.from == env!("CARGO_PKG_VERSION") {
            o.add(
                format!("secpipe-update-failed:{}", st.to),
                Warning,
                format!("secpipe could not update itself to {}", st.to),
                format!(
                    "The secpipe server asked for {}; this host still runs {}{}.\n{}\n\
                     Verify: journalctl -u secpipe-update.service; cat {}/{}\n\
                     Fix: sudo secpipe update --to {} (shows the error), or change the agent version on the server",
                    st.to,
                    st.from,
                    if st.rolled_back { " (rolled back after the new version failed its check)" } else { "" },
                    st.error.as_deref().unwrap_or(""),
                    ctx.cfg.host.state_dir.display(),
                    crate::selfupdate::STATUS_FILE,
                    st.to
                ),
            );
        }
    }
    Ok(o)
}

/// Newest kernel that has both modules and an image in /boot.
fn newest_installed_kernel() -> Option<String> {
    let mut v: Vec<String> = std::fs::read_dir("/lib/modules")
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|k| Path::new(&format!("/boot/vmlinuz-{k}")).exists())
        .collect();
    v.sort_by(|a, b| version_cmp(a, b));
    v.pop()
}
