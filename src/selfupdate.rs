//! `secpipe update`: upgrade secpipe itself, by hand or automatically (`secpipe update
//! --auto`, run by `secpipe-update.service` when the secpipe server asks for another version).
//! With `setup.rs`, the only code that changes the host.
//!
//! Trust: a release's `SHA256SUMS` must carry a minisign signature by a key in
//! `minisign.pub` (compiled in), and the `.deb` must match its line in `SHA256SUMS`. The
//! secpipe server only names a version; it can't supply a package. Releases before 0.5.1
//! are unsigned and can only be installed by hand with `--allow-unsigned`.
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

const RELEASES: &str = "https://github.com/mhxnahid/secpipe-agent/releases";
/// Verified packages, kept so an automatic update can roll back. Not /tmp: the processes
/// check flags executables in tmp dirs (and apt reads local packages as `_apt`).
const PACKAGES_DIR: &str = "/var/lib/secpipe/packages";
/// Packages kept in PACKAGES_DIR besides the one being installed.
const KEEP_PACKAGES: usize = 2;
/// In the state directory: the version the server asked for (written by `secpipe run`).
pub const WANTED_FILE: &str = "update-wanted";
/// In the state directory: the outcome of the last automatic update.
pub const STATUS_FILE: &str = "update-status.json";
/// Public keys whose signatures are accepted: `minisign.pub` in the repository. To rotate,
/// append the new key (comment line + key line) one release before signing with it.
const KEY_FILE: &str = include_str!("../minisign.pub");

fn release_keys() -> impl Iterator<Item = &'static str> {
    KEY_FILE.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
}

/// Where releases are downloaded from: `$SECPIPE_RELEASE_URL` (a mirror with the same
/// layout: `latest/download/<file>`, `download/v<version>/<file>`), else GitHub. A mirror
/// can't change what gets installed: the signature is still checked.
fn releases_base() -> String {
    std::env::var("SECPIPE_RELEASE_URL").ok().map(|u| u.trim_end_matches('/').to_string()).filter(|u| !u.is_empty()).unwrap_or_else(|| RELEASES.into())
}

fn arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        a => bail!("unsupported architecture: {a}"),
    }
}

/// `1.2.3`
pub fn valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 6 && p.chars().all(|c| c.is_ascii_digit()))
}

/// One release's package for this machine, from a verified SHA256SUMS.
struct Release {
    version: String,
    sha256: String,
    base: String,
    signed: bool,
}

impl Release {
    /// `version` None = the latest release.
    fn fetch(agent: &ureq::Agent, version: Option<&str>, allow_unsigned: bool) -> Result<Release> {
        let base = match version {
            Some(v) => format!("{}/download/v{}", releases_base(), v.trim_start_matches('v')),
            None => format!("{}/latest/download", releases_base()),
        };
        let sums = get(agent, &format!("{base}/SHA256SUMS"), 1 << 20)?.with_context(|| format!("no release at {base}"))?;
        let signed = match get(agent, &format!("{base}/SHA256SUMS.minisig"), 64 << 10)? {
            Some(sig) => {
                verify_signature(&sums, &String::from_utf8_lossy(&sig), release_keys()).with_context(|| format!("{base}/SHA256SUMS"))?;
                true
            }
            None if allow_unsigned => {
                eprintln!("warning: {base} is not signed; checking the package against SHA256SUMS only");
                false
            }
            None => bail!(
                "{base} is not signed (no SHA256SUMS.minisig; releases before 0.5.1 aren't). \
                 To install it anyway: sudo secpipe update --to <version> --allow-unsigned"
            ),
        };
        let arch = arch()?;
        let (found, sha256) = release_entry(&String::from_utf8_lossy(&sums), arch)
            .with_context(|| format!("no secpipe_<version>_{arch}.deb in {base}/SHA256SUMS"))?;
        if let Some(v) = version.map(|v| v.trim_start_matches('v')) {
            if v != found {
                bail!("{base}/SHA256SUMS is for {found}, not {v}");
            }
        }
        Ok(Release { version: found, sha256, base, signed })
    }

    fn deb(&self) -> String {
        format!("secpipe_{}_{}.deb", self.version, arch().unwrap_or("amd64"))
    }
}

/// The signature must be valid for one of `keys` (base64 minisign public keys).
fn verify_signature<'a>(data: &[u8], sig: &str, keys: impl Iterator<Item = &'a str>) -> Result<()> {
    let sig = minisign_verify::Signature::decode(sig).map_err(|e| anyhow::anyhow!("unreadable signature: {e}"))?;
    let mut tried = 0;
    for k in keys {
        tried += 1;
        let Ok(pk) = minisign_verify::PublicKey::from_base64(k) else { continue };
        if pk.verify(data, &sig, false).is_ok() {
            return Ok(());
        }
    }
    bail!("signature does not match any of the {tried} secpipe release key(s): not installing")
}

// ---------------------------------------------------------------- by hand

/// `secpipe update [--check] [--to <version>] [--allow-unsigned]`
pub fn self_update(check_only: bool, to: Option<&str>, allow_unsigned: bool) -> Result<()> {
    let current = env!("CARGO_PKG_VERSION");
    let agent = crate::report::http_agent(120);
    let rel = Release::fetch(&agent, to, allow_unsigned)?;
    match crate::util::version_cmp(&rel.version, current) {
        std::cmp::Ordering::Equal if to.is_none() || check_only => {
            println!("secpipe {current} is the latest version");
            return Ok(());
        }
        std::cmp::Ordering::Less if to.is_none() => {
            println!("secpipe {current} is newer than the latest release ({}); nothing to do", rel.version);
            return Ok(());
        }
        _ => {}
    }
    if check_only {
        println!(
            "available: {current} → {}{}\nrun: sudo secpipe update{}",
            rel.version,
            if rel.signed { " (signed)" } else { " (not signed)" },
            format!("{}{}", to.map(|v| format!(" --to {v}")).unwrap_or_default(), if rel.signed { "" } else { " --allow-unsigned" })
        );
        return Ok(());
    }
    preflight()?;
    let pkg = fetch_package(&agent, &rel)?;
    apt_install(&pkg)?;
    prune_packages(&[&pkg]);
    println!("updated: secpipe {current} → {}", installed_version().unwrap_or(rel.version));
    Ok(())
}

fn preflight() -> Result<()> {
    if !crate::util::is_root() {
        bail!("run as root: sudo secpipe update");
    }
    if crate::util::which("apt-get").is_none() {
        bail!("apt-get not found: secpipe supports Debian/Ubuntu only");
    }
    Ok(())
}

// ---------------------------------------------------------------- automatic

/// Outcome of the last automatic update, for `doctor` and the `updates` check.
#[derive(Debug, Serialize, Deserialize)]
pub struct Status {
    pub at: String,
    pub from: String,
    pub to: String,
    pub ok: bool,
    #[serde(default)]
    pub rolled_back: bool,
    #[serde(default)]
    pub error: Option<String>,
}

pub fn read_status(state_dir: &Path) -> Option<Status> {
    serde_json::from_slice(&std::fs::read(state_dir.join(STATUS_FILE)).ok()?).ok()
}

/// After a report was delivered: remember the version the server asked for, or forget a
/// request that no longer applies. Returns a line for the run output.
pub fn note_wanted(state_dir: &Path, wanted: Option<&str>) -> Option<String> {
    let current = env!("CARGO_PKG_VERSION");
    let path = state_dir.join(WANTED_FILE);
    let wanted = wanted.filter(|v| valid_version(v) && *v != current);
    // a failed attempt for a version the server no longer asks for is history: drop it, so
    // its `secpipe-update-failed` finding resolves
    if read_status(state_dir).is_some_and(|st| !st.ok && wanted != Some(st.to.as_str())) {
        let _ = std::fs::remove_file(state_dir.join(STATUS_FILE));
    }
    match wanted {
        Some(v) => {
            let _ = std::fs::write(&path, format!("{v}\n"));
            Some(if auto_enabled() {
                format!("server asks for secpipe {v} (this is {current}): installing it now (journalctl -u secpipe-update.service)")
            } else {
                format!("server asks for secpipe {v} (this is {current}); automatic updates are off: sudo secpipe update --to {v}, or sudo secpipe setup auto-update")
            })
        }
        None => {
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

pub fn auto_enabled() -> bool {
    crate::util::run("systemctl", &["is-enabled", "secpipe-update.path"], Duration::from_secs(10)).is_some_and(|r| r.stdout.trim() == "enabled")
}

/// `secpipe update --auto`: install the version in `<state_dir>/update-wanted`. One attempt
/// per request (the file is removed first; the next report asks again), signed releases
/// only, and back to the running version if the new one fails its check.
pub fn auto(state_dir: &Path) -> Result<()> {
    preflight()?;
    let wanted_path = state_dir.join(WANTED_FILE);
    let Some(want) = crate::util::read(&wanted_path).map(|s| s.trim().to_string()) else {
        println!("no update requested");
        return Ok(());
    };
    let _ = std::fs::remove_file(&wanted_path);
    let current = env!("CARGO_PKG_VERSION");
    if !valid_version(&want) {
        bail!("ignoring invalid version request '{want}'");
    }
    if want == current {
        println!("secpipe {current} is already installed");
        return Ok(());
    }
    println!("server asks for secpipe {want}; this is {current}");
    let (ok, rolled_back, error) = match auto_install(&want, current) {
        Ok(()) => (true, false, None),
        Err(Failure { rolled_back, error }) => (false, rolled_back, Some(error)),
    };
    let status = Status { at: crate::util::now_rfc3339(), from: current.into(), to: want.clone(), ok, rolled_back, error: error.clone() };
    let _ = std::fs::write(state_dir.join(STATUS_FILE), serde_json::to_vec_pretty(&status)?);
    match error {
        None => {
            println!("updated: secpipe {current} → {want}");
            Ok(())
        }
        Some(e) => bail!("{e}"),
    }
}

struct Failure {
    rolled_back: bool,
    error: String,
}
impl<E: std::fmt::Display> From<E> for Failure {
    fn from(e: E) -> Self {
        Failure { rolled_back: false, error: e.to_string() }
    }
}

fn auto_install(want: &str, current: &str) -> std::result::Result<(), Failure> {
    let agent = crate::report::http_agent(120);
    let target = Release::fetch(&agent, Some(want), false).map_err(|e| format!("{e:#}"))?;
    // a way back: the running version's package (cached, or from its release)
    let back = cached_package(current).or_else(|| {
        Release::fetch(&agent, Some(current), true).and_then(|r| fetch_package(&agent, &r)).map_err(|e| eprintln!("note: no rollback package: {e:#}")).ok()
    });
    let pkg = fetch_package(&agent, &target).map_err(|e| format!("{e:#}"))?;
    apt_install(&pkg).map_err(|e| format!("{e:#}"))?;
    let keep: Vec<&Path> = [Some(pkg.as_path()), back.as_deref()].into_iter().flatten().collect();
    prune_packages(&keep);
    let Err(e) = health(want) else { return Ok(()) };
    let Some(back) = back else {
        return Err(Failure { rolled_back: false, error: format!("{want} was installed but failed its check ({e:#}); no package of {current} to roll back to") });
    };
    match apt_install(&back) {
        Ok(()) => Err(Failure { rolled_back: true, error: format!("{want} failed its check ({e:#}); rolled back to {current}") }),
        Err(e2) => Err(Failure { rolled_back: false, error: format!("{want} failed its check ({e:#}) and rolling back to {current} failed: {e2:#}") }),
    }
}

/// The installed binary is the wanted version and accepts this host's configuration.
fn health(want: &str) -> Result<()> {
    match installed_version() {
        Some(v) if v == want => {}
        Some(v) => bail!("/usr/bin/secpipe reports version {v}"),
        None => bail!("/usr/bin/secpipe does not run"),
    }
    let r = crate::util::run("/usr/bin/secpipe", &["config"], Duration::from_secs(30)).context("/usr/bin/secpipe does not run")?;
    if !r.ok() {
        bail!("it rejects this host's configuration: {}", r.stderr.trim());
    }
    Ok(())
}

fn installed_version() -> Option<String> {
    crate::util::run("/usr/bin/secpipe", &["--version"], Duration::from_secs(10)).and_then(|r| r.stdout.split_whitespace().nth(1).map(String::from))
}

// ---------------------------------------------------------------- packages

fn cached_package(version: &str) -> Option<PathBuf> {
    let p = Path::new(PACKAGES_DIR).join(format!("secpipe_{version}_{}.deb", arch().ok()?));
    p.is_file().then_some(p)
}

/// Download the release's .deb into PACKAGES_DIR and check it against SHA256SUMS.
fn fetch_package(agent: &ureq::Agent, rel: &Release) -> Result<PathBuf> {
    let url = format!("{}/{}", rel.base, rel.deb());
    println!("downloading {url}");
    let bytes = get(agent, &url, 64 << 20)?.with_context(|| format!("{url}: not found"))?;
    // apt drops privileges to _apt to read local packages: the dir and file must be world-readable
    std::fs::create_dir_all(PACKAGES_DIR).with_context(|| format!("creating {PACKAGES_DIR}"))?;
    std::fs::set_permissions(PACKAGES_DIR, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    let _ = std::fs::remove_dir_all("/var/lib/secpipe/update"); // used by 0.4.1–0.5.0
    let part = Path::new(PACKAGES_DIR).join(format!("{}.part", rel.deb()));
    std::fs::write(&part, &bytes).with_context(|| format!("writing {}", part.display()))?;
    let got = crate::util::run("sha256sum", &[&part.to_string_lossy()], Duration::from_secs(60)).context("sha256sum not found")?;
    let got = got.stdout.split_whitespace().next().unwrap_or_default().to_string();
    if !got.eq_ignore_ascii_case(&rel.sha256) {
        let _ = std::fs::remove_file(&part);
        bail!("checksum mismatch for {url} (expected {}, got {got}); not installing", rel.sha256);
    }
    let path = Path::new(PACKAGES_DIR).join(rel.deb());
    std::fs::rename(&part, &path)?;
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    println!("checksum OK{}", if rel.signed { ", signature OK" } else { "" });
    Ok(path)
}

/// Keep `keep` plus the newest KEEP_PACKAGES packages.
fn prune_packages(keep: &[&Path]) {
    let Ok(rd) = std::fs::read_dir(PACKAGES_DIR) else { return };
    let mut debs: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "deb" || x == "part"))
        .filter(|p| !keep.contains(&p.as_path()))
        .filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p)))
        .collect();
    debs.sort();
    let excess = debs.len().saturating_sub(KEEP_PACKAGES.saturating_sub(keep.len()));
    for (_, p) in debs.into_iter().take(excess) {
        let _ = std::fs::remove_file(p);
    }
}

fn apt_install(path: &Path) -> Result<()> {
    println!("installing {} …", path.display());
    // keep locally changed conffiles (/etc/secpipe/config.toml) without prompting; wait for
    // a running unattended-upgrades instead of failing on its lock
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
            "DPkg::Lock::Timeout=600",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            &path.to_string_lossy(),
        ],
        Duration::from_secs(1500),
    )
    .context("env not found")?;
    if !r.ok() {
        bail!("apt-get install failed:\n{}{}", r.stdout, r.stderr);
    }
    Ok(())
}

/// GET with a size limit. Ok(None) = 404.
fn get(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    let mut r = agent.get(url).call().with_context(|| format!("GET {url}"))?;
    match r.status().as_u16() {
        200 => Ok(Some(r.body_mut().with_config().limit(limit).read_to_vec().with_context(|| format!("reading {url}"))?)),
        404 => Ok(None),
        code => bail!("GET {url}: HTTP {code}"),
    }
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
                    1644df31c178707a5638aa291aa1e887fee25a36a95375461eb76ab68951b7bf  secpipe_amd64.deb\n\
                    2644df31c178707a5638aa291aa1e887fee25a36a95375461eb76ab68951b7bf  secpipe_0.4.0_macos_arm64.tar.gz\n";
        let (v, sha) = release_entry(sums, "arm64").unwrap();
        assert_eq!(v, "0.4.0");
        assert!(sha.starts_with("53fcc6"));
        assert_eq!(release_entry(sums, "amd64").unwrap().0, "0.4.0");
        assert!(release_entry("abc  secpipe_amd64.deb", "amd64").is_none());
    }

    // test-only key pair, made with `minisign -G -E -W`; not the release key
    const TEST_KEY: &str = "RWQmRd3jpbdjRIj7cCCLzfx1n0vctB1M0DwjQMdFpmCD+W0dIS0Wuo9b";
    const TEST_SIG: &str = "untrusted comment: signature from minisign secret key
RUQmRd3jpbdjRNCBHUkpf6Qcc/+5xO2UONtawlIgqtq9ECpVXmKNLm5zDhpRrAlKzSGFkS5elnJHXdTNXDWmk8/GgK3c2Fs5OA8=
trusted comment: secpipe 9.9.9 SHA256SUMS
XysZVx2Th83HEC/4NMtHbOzbTIoo5ccQiDM99acmRJwHzvZezE5ZFxo9oCmcaRdWngDuQw+/vP0kjtz2jN9GAA==
";
    const SIGNED: &[u8] = b"abc  secpipe_9.9.9_amd64.deb\n";

    #[test]
    fn signatures() {
        verify_signature(SIGNED, TEST_SIG, [TEST_KEY].into_iter()).unwrap();
        // the release key didn't sign the test file; a key list with both still accepts it
        assert!(verify_signature(SIGNED, TEST_SIG, release_keys()).is_err());
        verify_signature(SIGNED, TEST_SIG, release_keys().chain([TEST_KEY])).unwrap();
        // changed content
        assert!(verify_signature(b"abd  secpipe_9.9.9_amd64.deb\n", TEST_SIG, [TEST_KEY].into_iter()).is_err());
        // changed trusted comment
        let forged = TEST_SIG.replace("secpipe 9.9.9", "secpipe 9.9.8");
        assert!(verify_signature(SIGNED, &forged, [TEST_KEY].into_iter()).is_err());
        assert!(verify_signature(SIGNED, "garbage", [TEST_KEY].into_iter()).is_err());
        assert_eq!(release_keys().count(), 1);
    }

    #[test]
    fn wanted_and_stale_failures() {
        let dir = std::env::temp_dir().join(format!("secpipe-wanted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let failed = |to: &str| {
            let st = Status { at: "2026-12-15T00:00:00Z".into(), from: env!("CARGO_PKG_VERSION").into(), to: to.into(), ok: false, rolled_back: false, error: Some("x".into()) };
            std::fs::write(dir.join(STATUS_FILE), serde_json::to_vec(&st).unwrap()).unwrap();
        };
        assert!(note_wanted(&dir, Some("99.0.0")).is_some());
        assert_eq!(std::fs::read_to_string(dir.join(WANTED_FILE)).unwrap().trim(), "99.0.0");
        // still asked for the version that failed: keep the failure (its finding stays)
        failed("99.0.0");
        note_wanted(&dir, Some("99.0.0"));
        assert!(read_status(&dir).is_some());
        // asked for something else: the old failure goes
        note_wanted(&dir, Some("99.0.1"));
        assert!(read_status(&dir).is_none());
        // no longer asked: request and failure go
        failed("99.0.1");
        assert!(note_wanted(&dir, None).is_none());
        assert!(!dir.join(WANTED_FILE).exists() && read_status(&dir).is_none());
        // invalid or own version: nothing requested
        assert!(note_wanted(&dir, Some("bad")).is_none() && note_wanted(&dir, Some(env!("CARGO_PKG_VERSION"))).is_none());
        assert!(!dir.join(WANTED_FILE).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn versions() {
        assert!(valid_version("0.5.1") && valid_version("10.20.300"));
        for bad in ["", "0.5", "0.5.1.2", "v0.5.1", "0.5.1-rc1", "0.5.x", "../../x", "0.5.1\n"] {
            assert!(!valid_version(bad), "{bad:?}");
        }
    }
}
