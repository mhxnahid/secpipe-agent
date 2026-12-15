//! Commands that change the host: `secpipe setup updates` (security-only
//! unattended-upgrades) and `secpipe setup auto-update`. Upgrading secpipe itself is in
//! `selfupdate.rs`.
use anyhow::{bail, Context, Result};
use std::time::Duration;

pub fn updates(auto_reboot: Option<&str>) -> Result<()> {
    if !crate::util::is_root() {
        bail!("run as root");
    }
    let (id, _, pretty) = crate::util::os_release();
    if crate::util::which("unattended-upgrade").is_none() {
        println!("installing unattended-upgrades …");
        let r = crate::util::run("apt-get", &["install", "-y", "--no-install-recommends", "unattended-upgrades"], Duration::from_secs(600))
            .context("apt-get not found")?;
        if !r.ok() {
            bail!("apt-get install failed:\n{}", r.stderr);
        }
    }
    let origins = match id.as_str() {
        "ubuntu" => concat!(
            "        \"origin=Ubuntu,archive=${distro_codename}-security,label=Ubuntu\";\n",
            "        \"origin=UbuntuESMApps,archive=${distro_codename}-apps-security\";\n",
            "        \"origin=UbuntuESM,archive=${distro_codename}-infra-security\";\n"
        ),
        "debian" => concat!(
            "        \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";\n",
            "        \"origin=Debian,codename=${distro_codename},label=Debian-Security\";\n"
        ),
        other => bail!("unsupported distribution '{other}' ({pretty})"),
    };
    let reboot = match auto_reboot {
        Some(t) => format!("Unattended-Upgrade::Automatic-Reboot \"true\";\nUnattended-Upgrade::Automatic-Reboot-Time \"{t}\";\n"),
        None => "Unattended-Upgrade::Automatic-Reboot \"false\";\n".to_string(),
    };
    write(
        "/etc/apt/apt.conf.d/20auto-upgrades",
        "// Managed by secpipe\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::AutocleanInterval \"7\";\n",
    )?;
    write(
        "/etc/apt/apt.conf.d/52secpipe-unattended-upgrades",
        &format!(
            "// Managed by secpipe. Security updates only.\n\
             #clear Unattended-Upgrade::Origins-Pattern;\n\
             #clear Unattended-Upgrade::Allowed-Origins;\n\
             Unattended-Upgrade::Origins-Pattern {{\n{origins}}};\n\
             {reboot}\
             Unattended-Upgrade::Remove-Unused-Kernel-Packages \"true\";\n\
             Unattended-Upgrade::Remove-New-Unused-Dependencies \"true\";\n"
        ),
    )?;
    for t in ["apt-daily.timer", "apt-daily-upgrade.timer"] {
        crate::util::run("systemctl", &["enable", "--now", t], Duration::from_secs(30));
    }
    let dry = crate::util::run("unattended-upgrade", &["--dry-run", "--debug"], Duration::from_secs(300));
    let origins_line = dry
        .as_ref()
        .and_then(|r| r.stdout.lines().chain(r.stderr.lines()).find(|l| l.starts_with("Allowed origins are:")).map(String::from))
        .unwrap_or_else(|| "(could not verify)".into());
    println!("security-only unattended-upgrades configured on {pretty}");
    println!("{origins_line}");
    Ok(())
}

fn write(path: &str, content: &str) -> Result<()> {
    std::fs::write(path, content).with_context(|| format!("writing {path}"))?;
    println!("wrote {path}");
    Ok(())
}

// ---------------------------------------------------------------- automatic agent updates

/// `secpipe setup auto-update [--off]`: let secpipe-update.service install the version the
/// secpipe server asks for (see `selfupdate.rs`).
pub fn auto_update(off: bool) -> Result<()> {
    if !crate::util::is_root() {
        bail!("run as root");
    }
    let unit = "secpipe-update.path";
    let args: &[&str] = if off { &["disable", "--now", unit] } else { &["enable", "--now", unit] };
    let r = crate::util::run("systemctl", args, Duration::from_secs(30)).context("systemctl not found")?;
    if !r.ok() {
        bail!("systemctl {} failed: {}", args.join(" "), r.stderr.trim());
    }
    if off {
        println!("automatic updates off: secpipe only changes version when you run `secpipe update`");
    } else {
        println!(
            "automatic updates on: when the secpipe server asks for another version, {unit} starts\n\
             secpipe-update.service, which installs that version (signed releases only) and rolls back\n\
             if the new version fails its check. Without a server nothing happens.\n\
             Last attempt: /var/lib/secpipe/{}; log: journalctl -u secpipe-update.service",
            crate::selfupdate::STATUS_FILE
        );
    }
    Ok(())
}
