//! `secpipe setup updates`: security-only unattended-upgrades.
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::time::Duration;

pub fn updates(auto_reboot: Option<&str>) -> Result<()> {
    if !crate::util::is_root() {
        bail!("run as root");
    }
    let (id, _, pretty) = crate::util::os_release();
    let proxmox = Path::new("/usr/bin/pveversion").exists();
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
    let reboot = match (auto_reboot, proxmox) {
        (Some(_), true) => {
            eprintln!("note: Proxmox host, automatic reboot stays disabled");
            "Unattended-Upgrade::Automatic-Reboot \"false\";\n".to_string()
        }
        (Some(t), false) => format!("Unattended-Upgrade::Automatic-Reboot \"true\";\nUnattended-Upgrade::Automatic-Reboot-Time \"{t}\";\n"),
        (None, _) => "Unattended-Upgrade::Automatic-Reboot \"false\";\n".to_string(),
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
    if proxmox {
        write(
            "/etc/apt/preferences.d/proxmox-zfs",
            "# Managed by secpipe: prefer Proxmox ZFS builds over Debian contrib\n\
             Package: zfs* libzfs* libzpool* libnvpair* libuutil* spl*\n\
             Pin: origin download.proxmox.com\nPin-Priority: 600\n",
        )?;
    }
    for t in ["apt-daily.timer", "apt-daily-upgrade.timer"] {
        crate::util::run("systemctl", &["enable", "--now", t], Duration::from_secs(30));
    }
    let dry = crate::util::run("unattended-upgrade", &["--dry-run", "--debug"], Duration::from_secs(300));
    let origins_line = dry
        .as_ref()
        .and_then(|r| r.stdout.lines().chain(r.stderr.lines()).find(|l| l.starts_with("Allowed origins are:")).map(String::from))
        .unwrap_or_else(|| "(could not verify)".into());
    println!("security-only unattended-upgrades configured on {pretty}{}", if proxmox { " (Proxmox)" } else { "" });
    println!("{origins_line}");
    Ok(())
}

fn write(path: &str, content: &str) -> Result<()> {
    std::fs::write(path, content).with_context(|| format!("writing {path}"))?;
    println!("wrote {path}");
    Ok(())
}
