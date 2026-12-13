//! Commands that change the host: `secpipe setup updates` (security-only
//! unattended-upgrades) and `secpipe update` (upgrade secpipe itself).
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

// ---------------------------------------------------------------- secpipe update

const RELEASES: &str = "https://github.com/mhxnahid/secpipe-agent/releases";
/// Downloads land here (not /tmp: the processes check flags executables in tmp dirs).
const UPDATE_DIR: &str = "/var/lib/secpipe/update";

/// Upgrade secpipe to the latest release (or `to`), verified against the release's SHA256SUMS.
pub fn self_update(check_only: bool, to: Option<&str>) -> Result<()> {
    let current = env!("CARGO_PKG_VERSION");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => bail!("unsupported architecture: {a}"),
    };
    let agent = crate::report::http_agent(120);
    let base = match to {
        Some(v) => format!("{RELEASES}/download/v{}", v.trim_start_matches('v')),
        None => format!("{RELEASES}/latest/download"),
    };
    let sums = get(&agent, &format!("{base}/SHA256SUMS"), 1 << 20)?;
    let sums = String::from_utf8_lossy(&sums);
    let (version, sha) = release_entry(&sums, arch).with_context(|| format!("no secpipe_<version>_{arch}.deb in {base}/SHA256SUMS"))?;

    match crate::util::version_cmp(&version, current) {
        std::cmp::Ordering::Equal if to.is_none() || check_only => {
            println!("secpipe {current} is the latest version");
            return Ok(());
        }
        std::cmp::Ordering::Less if to.is_none() => {
            println!("secpipe {current} is newer than the latest release ({version}); nothing to do");
            return Ok(());
        }
        _ => {}
    }
    if check_only {
        println!("available: {current} → {version}\nrun: sudo secpipe update{}", to.map(|v| format!(" --to {v}")).unwrap_or_default());
        return Ok(());
    }
    if !crate::util::is_root() {
        bail!("run as root: sudo secpipe update");
    }
    if crate::util::which("apt-get").is_none() {
        bail!("apt-get not found: secpipe supports Debian/Ubuntu only");
    }

    let deb = format!("secpipe_{version}_{arch}.deb");
    let url = format!("{RELEASES}/download/v{version}/{deb}");
    println!("downloading {url}");
    let bytes = get(&agent, &url, 64 << 20)?;
    // apt drops privileges to _apt to read local packages: the dir and file must be world-readable
    std::fs::create_dir_all(UPDATE_DIR).with_context(|| format!("creating {UPDATE_DIR}"))?;
    std::fs::set_permissions(UPDATE_DIR, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    let path = format!("{UPDATE_DIR}/{deb}");
    std::fs::write(&path, &bytes).with_context(|| format!("writing {path}"))?;
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    let res = verify_and_install(&path, &sha);
    let _ = std::fs::remove_file(&path);
    res?;

    let now = crate::util::run("/usr/bin/secpipe", &["--version"], Duration::from_secs(10))
        .and_then(|r| r.stdout.split_whitespace().nth(1).map(String::from))
        .unwrap_or(version);
    println!("updated: secpipe {current} → {now}");
    Ok(())
}

fn verify_and_install(path: &str, sha: &str) -> Result<()> {
    let got = crate::util::run("sha256sum", &[path], Duration::from_secs(60)).context("sha256sum not found")?;
    let got = got.stdout.split_whitespace().next().unwrap_or_default().to_string();
    if !got.eq_ignore_ascii_case(sha) {
        bail!("checksum mismatch for {path} (expected {sha}, got {got}); not installing");
    }
    println!("checksum OK, installing …");
    // keep locally changed conffiles (/etc/secpipe/config.toml) without prompting
    let r = crate::util::run(
        "env",
        &[
            "DEBIAN_FRONTEND=noninteractive",
            "apt-get",
            "install",
            "-y",
            "-q",
            "--allow-downgrades",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            path,
        ],
        Duration::from_secs(900),
    )
    .context("env not found")?;
    if !r.ok() {
        bail!("apt-get install failed:\n{}{}", r.stdout, r.stderr);
    }
    Ok(())
}

fn get(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>> {
    let mut r = agent.get(url).call().with_context(|| format!("GET {url}"))?;
    let code = r.status().as_u16();
    if code != 200 {
        bail!("GET {url}: HTTP {code}");
    }
    Ok(r.body_mut().with_config().limit(limit).read_to_vec().with_context(|| format!("reading {url}"))?)
}

/// From a SHA256SUMS file: (version, sha256) of `secpipe_<version>_<arch>.deb`.
fn release_entry(sums: &str, arch: &str) -> Option<(String, String)> {
    sums.lines().find_map(|l| {
        let (sha, file) = l.split_once(char::is_whitespace)?;
        let file = file.trim().trim_start_matches('*');
        let version = file.strip_prefix("secpipe_")?.strip_suffix(&format!("_{arch}.deb"))?;
        (!version.is_empty() && sha.len() == 64).then(|| (version.to_string(), sha.to_string()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_versioned_deb() {
        let sums = "1644df31c178707a5638aa291aa1e887fee25a36a95375461eb76ab68951b7bf  secpipe_0.4.0_amd64.deb\n\
                    53fcc6d31287d3f2de7bd484ef903cf6adcfdc0c05403cfd5d012fa507a0bcb8  secpipe_0.4.0_arm64.deb\n\
                    1644df31c178707a5638aa291aa1e887fee25a36a95375461eb76ab68951b7bf  secpipe_amd64.deb\n";
        let (v, sha) = release_entry(sums, "arm64").unwrap();
        assert_eq!(v, "0.4.0");
        assert!(sha.starts_with("53fcc6"));
        assert_eq!(release_entry(sums, "amd64").unwrap().0, "0.4.0");
        assert!(release_entry("abc  secpipe_amd64.deb", "amd64").is_none());
    }
}
