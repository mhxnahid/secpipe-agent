//! `secpipe scan`: on-demand scan of application projects, for development machines and CI.
//!
//! Reuses the `apps` check (discovery, package inventory, configuration findings) on the
//! given directories and matches the packages against vulnerability databases: through the
//! secpipe server when the machine is enrolled (the server also keeps the inventory), else
//! with a local Trivy when installed. Needs no root and no systemd; without a server nothing
//! is sent anywhere. The result is printed and kept as `last-scan.json` in the state directory.
use crate::checks::apps::{self, Package};
use crate::config::{AppsCfg, Config};
use crate::model::{Finding, Outcome, Severity};
use crate::util;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Check name of the vulnerability findings (the same name a secpipe server uses).
const VULNS: &str = "vulns";
/// `apps` findings about file permissions: they matter on shared servers, not on a
/// single-user development machine.
const SERVER_ONLY: &[&str] = &["env-readable:", "storage-world-writable:"];

pub struct Opts {
    pub paths: Vec<PathBuf>,
    pub json: bool,
    pub details: bool,
    pub no_vulns: bool,
    /// Don't contact the secpipe server.
    pub local: bool,
    pub fail_on: Option<Severity>,
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub agent_version: &'static str,
    pub host: String,
    pub os: String,
    pub arch: &'static str,
    pub started_at: String,
    pub duration_ms: u128,
    pub roots: Vec<String>,
    /// "server", "trivy", or "none" with the reason in `vulns_note`.
    pub vulns_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vulns_note: Option<String>,
    pub projects: Vec<ScanProject>,
    /// Unreadable / unparsable / oversized files.
    pub errors: Vec<String>,
    /// Discovery stopped at the directory limit.
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct ScanProject {
    pub path: String,
    /// Git remote without scheme, credentials or `.git`, e.g. `github.com/acme/shop`.
    /// The same project on another machine has the same `repo` + `subdir`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// Project directory inside the repository ("" = the repository root).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subdir: Option<String>,
    pub kinds: Vec<&'static str>,
    pub findings: Vec<Finding>,
    pub packages: Vec<Package>,
}

/// Runs the scan and prints it. Returns false when a finding reaches `fail_on`.
pub fn run(cfg: &Config, opts: &Opts) -> Result<bool> {
    let t = Instant::now();
    let started_at = util::now_rfc3339();
    let roots = roots(cfg, &opts.paths)?;
    let apps_cfg = AppsCfg {
        enabled: true,
        paths: vec![],
        discover: true,
        roots: roots.iter().map(|p| p.display().to_string()).collect(),
        max_depth: cfg.scan.max_depth,
        include_dev: cfg.scan.include_dev,
        skip_paths: cfg.scan.skip_paths.iter().map(|p| expand_home(p).display().to_string()).collect(),
        ignore: vec![],
    };
    let (dirs, truncated) = apps::find_projects(&apps_cfg);
    let mut errors = vec![];
    let mut projects = vec![];
    for dir in &dirs {
        let p = apps::inspect(dir, apps_cfg.include_dev, &mut errors);
        let mut o = Outcome::default();
        apps::config_findings(dir, &p.kinds, &mut o);
        o.findings.retain(|f| !SERVER_ONLY.iter().any(|k| f.key.starts_with(k)));
        for f in &mut o.findings {
            f.check = "apps".into();
        }
        let (repo, subdir) = match repo_of(dir) {
            Some((r, s)) => (Some(r), Some(s)),
            None => (None, None),
        };
        projects.push(ScanProject { path: p.path, repo, subdir, kinds: p.kinds, findings: o.findings, packages: p.packages });
    }

    for p in &mut projects {
        p.findings.retain(|f| !ignored(&cfg.scan.ignore, &f.key));
    }
    // the whole configured set was scanned: the server may forget projects that are gone
    let complete = opts.paths.is_empty() && !cfg.scan.roots.is_empty();
    let use_server = cfg.server.url.is_some() && cfg.scan.server && !opts.local;
    let (vulns_source, vulns_note) = if opts.no_vulns || !cfg.scan.vulns {
        ("none", Some("vulnerability matching is turned off".to_string()))
    } else {
        let via_server = if use_server { Some(server_vulns(cfg, &mut projects, complete)) } else { None };
        match via_server {
            Some(Ok(())) => ("server", None),
            other => {
                let server_err = other.and_then(Result::err).map(|e| format!("secpipe server: {e:#}"));
                match (match_vulns(cfg, &mut projects), server_err) {
                    (Ok(()), None) => ("trivy", None),
                    (Ok(()), Some(se)) => ("trivy", Some(format!("{se}; matched with the local Trivy, nothing was uploaded"))),
                    (Err(e), None) => ("none", Some(format!("{e:#}"))),
                    (Err(e), Some(se)) => ("none", Some(format!("{se}; {e:#}"))),
                }
            }
        }
    };
    for p in &mut projects {
        p.findings.retain(|f| !ignored(&cfg.scan.ignore, &f.key));
        p.findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.key.cmp(&b.key)));
    }

    let (id, ver, _) = util::os_release();
    let report = ScanReport {
        agent_version: env!("CARGO_PKG_VERSION"),
        host: cfg.host_name(),
        os: format!("{id}-{ver}"),
        arch: std::env::consts::ARCH,
        started_at,
        duration_ms: t.elapsed().as_millis(),
        roots: roots.iter().map(|p| p.display().to_string()).collect(),
        vulns_source,
        vulns_note,
        projects,
        errors,
        truncated,
    };
    let body = serde_json::to_vec_pretty(&report)?;
    let dir = state_dir(cfg);
    if std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(dir.join("last-scan.json"), &body)).is_err() {
        eprintln!("note: could not save the result in {}", dir.display());
    }
    if opts.json {
        println!("{}", String::from_utf8_lossy(&body));
    } else {
        print(&report, opts.details);
    }
    Ok(!opts.fail_on.is_some_and(|min| report.projects.iter().flat_map(|p| &p.findings).any(|f| f.severity >= min)))
}

/// Directories to search: the given paths, else `[scan] roots`, else the current directory.
fn roots(cfg: &Config, paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let given: Vec<PathBuf> = if !paths.is_empty() {
        paths.to_vec()
    } else if !cfg.scan.roots.is_empty() {
        cfg.scan.roots.iter().map(|r| expand_home(r)).collect()
    } else {
        vec![PathBuf::from(".")]
    };
    let mut out = vec![];
    for p in given {
        let c = p.canonicalize().with_context(|| format!("{}", p.display()))?;
        if !c.is_dir() {
            bail!("{} is not a directory", p.display());
        }
        out.push(c);
    }
    Ok(out)
}

fn expand_home(p: &str) -> PathBuf {
    match (p.strip_prefix("~/").or((p == "~").then_some("")), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(p),
    }
}

/// Where the last result is kept: the host state directory for root, else
/// `$XDG_STATE_HOME/secpipe` (`~/.local/state/secpipe`).
pub fn state_dir(cfg: &Config) -> PathBuf {
    if util::is_root() {
        return cfg.host.state_dir.clone();
    }
    let xdg = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    match xdg.or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state"))) {
        Some(base) => base.join("secpipe"),
        None => std::env::temp_dir().join("secpipe"),
    }
}

/// An `ignore` entry matches the exact key, or `<type>/<name>` for that package in any project.
pub(crate) fn ignored(ignore: &[String], key: &str) -> bool {
    ignore.iter().any(|i| key == i || key.strip_suffix(i.as_str()).is_some_and(|rest| rest.ends_with(':')))
}

// ---------------------------------------------------------------- repository identity

/// (normalized remote, project dir relative to the repository root) for a project inside a
/// git checkout with a network remote.
fn repo_of(dir: &Path) -> Option<(String, String)> {
    for root in dir.ancestors() {
        let dot_git = root.join(".git");
        let Ok(meta) = std::fs::metadata(&dot_git) else { continue };
        let git_dir = if meta.is_dir() {
            dot_git
        } else {
            // worktree or submodule: `.git` is a file "gitdir: <path>"
            let text = util::read(&dot_git)?;
            let target = root.join(text.trim().strip_prefix("gitdir:")?.trim());
            match util::read(target.join("commondir")) {
                Some(common) => target.join(common.trim()),
                None => target,
            }
        };
        let remote = normalize_remote(&remote_url(&util::read(git_dir.join("config"))?)?)?;
        let subdir = dir.strip_prefix(root).ok()?.display().to_string();
        return Some((remote, subdir));
    }
    None
}

/// URL of `origin` (else the first remote) in a git config file.
fn remote_url(config: &str) -> Option<String> {
    let mut section = String::new();
    let mut first = None;
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line.to_string();
        } else if section.starts_with("[remote ") {
            let Some((k, v)) = line.split_once('=') else { continue };
            if k.trim() == "url" {
                if section == "[remote \"origin\"]" {
                    return Some(v.trim().to_string());
                }
                first.get_or_insert_with(|| v.trim().to_string());
            }
        }
    }
    first
}

/// `git@github.com:Acme/shop.git`, `https://user:token@github.com/Acme/shop.git` and
/// `ssh://git@github.com:22/Acme/shop` → `github.com/Acme/shop`. Credentials never leave
/// this function. Local paths are not an identity → None.
fn normalize_remote(url: &str) -> Option<String> {
    let url = url.trim();
    let (host, path) = if let Some((_, rest)) = url.split_once("://") {
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit('@').next()?;
        let host = if host.starts_with('[') { host } else { host.split(':').next()? };
        (host, path)
    } else {
        // scp-like: [user@]host:path
        let (authority, path) = url.split_once(':')?;
        if authority.contains('/') {
            return None;
        }
        (authority.rsplit('@').next()?, path)
    };
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path).trim_end_matches('/');
    (!host.is_empty() && !path.is_empty() && url.split_once("://").is_none_or(|(s, _)| s != "file")).then(|| format!("{}/{path}", host.to_lowercase()))
}

// ---------------------------------------------------------------- vulnerabilities (secpipe server)

/// Upload the inventory to the secpipe server this machine is enrolled with; it answers
/// with the vulnerable packages and keeps the inventory for its own UI and alerts.
fn server_vulns(cfg: &Config, projects: &mut [ScanProject], complete: bool) -> Result<()> {
    let agent = crate::report::http_agent(180);
    let server = crate::report::server::Server::new(cfg, &agent)?.context("not enrolled")?;
    let (id, ver, _) = util::os_release();
    let body = serde_json::json!({
        "agent_version": env!("CARGO_PKG_VERSION"),
        "os": format!("{id}-{ver}"),
        "arch": std::env::consts::ARCH,
        "complete": complete,
        "record": true,
        "projects": &*projects,
    });
    let answer = server.scan(&serde_json::to_vec(&body)?)?;
    if let Some(v) = answer["agent"]["version"].as_str().filter(|v| *v != env!("CARGO_PKG_VERSION")) {
        eprintln!("note: the secpipe server suggests secpipe {v} (this is {})", env!("CARGO_PKG_VERSION"));
    }
    let vulnerable: Vec<ServerVulnerable> = serde_json::from_value(answer["vulnerable"].clone()).context("scan response")?;
    let by_pkg: HashMap<PkgKey, Vec<Vuln>> = vulnerable.into_iter().map(|v| ((v.kind, v.name, v.version), v.advisories)).collect();
    for p in projects.iter_mut() {
        for pkg in &p.packages {
            if let Some(vs) = by_pkg.get(&(pkg.kind.to_string(), pkg.name.clone(), pkg.version.clone())) {
                p.findings.push(vuln_finding(&p.path, pkg, vs));
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct ServerVulnerable {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    version: String,
    #[serde(default)]
    advisories: Vec<Vuln>,
}

// ---------------------------------------------------------------- vulnerabilities (Trivy)

#[derive(Debug, Clone, Deserialize)]
struct Vuln {
    id: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    fixed: String,
    #[serde(default)]
    url: String,
}

type PkgKey = (String, String, String);

/// Adds one `vulns` finding per vulnerable package to each project.
fn match_vulns(cfg: &Config, projects: &mut [ScanProject]) -> Result<()> {
    let mut index: BTreeMap<PkgKey, usize> = BTreeMap::new();
    for p in projects.iter().flat_map(|p| &p.packages) {
        let next = index.len();
        index.entry((p.kind.to_string(), p.name.clone(), p.version.clone())).or_insert(next);
    }
    if index.is_empty() {
        return Ok(());
    }
    let bin = util::which(&cfg.scan.trivy).with_context(|| {
        format!("Trivy not found ('{}'): packages were listed but not matched against vulnerability databases. Install Trivy or set [scan] trivy", cfg.scan.trivy)
    })?;
    let dir = state_dir(cfg);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let sbom = dir.join("scan.cdx.json");
    std::fs::write(&sbom, serde_json::to_vec(&cyclonedx(&index))?).with_context(|| format!("writing {}", sbom.display()))?;
    let timeout = Duration::from_secs(cfg.scan.trivy_timeout_secs.max(30));
    let (bin, sbom) = (bin.to_string_lossy(), sbom.to_string_lossy());
    let trivy = |extra: &[&str]| -> Result<String> {
        let mut args = vec!["sbom", "--quiet", "--scanners", "vuln", "--format", "json"];
        args.extend_from_slice(extra);
        args.push(&sbom);
        let o = util::run(&bin, &args, timeout).with_context(|| format!("could not start {bin}"))?;
        if !o.ok() {
            let tail: Vec<&str> = o.stderr.lines().rev().take(3).collect::<Vec<_>>().into_iter().rev().collect();
            match o.code {
                Some(c) => bail!("trivy exited with {c}: {}", tail.join(" | ")),
                None => bail!("trivy timed out after {}s", timeout.as_secs()),
            }
        }
        Ok(o.stdout)
    };
    // the database can't be updated (offline): use the one already downloaded
    let out = trivy(&[]).or_else(|first| trivy(&["--skip-db-update"]).map_err(|_| first))?;
    let vulns = parse_trivy(out.as_bytes())?;
    for p in projects.iter_mut() {
        for pkg in &p.packages {
            let i = index[&(pkg.kind.to_string(), pkg.name.clone(), pkg.version.clone())];
            if let Some(vs) = vulns.get(&i) {
                p.findings.push(vuln_finding(&p.path, pkg, vs));
            }
        }
    }
    Ok(())
}

/// CycloneDX 1.5 SBOM with one component per package; `bom-ref` is the package's index.
fn cyclonedx(index: &BTreeMap<PkgKey, usize>) -> serde_json::Value {
    let components: Vec<_> = index
        .iter()
        .map(|((kind, name, version), i)| {
            serde_json::json!({ "type": "library", "bom-ref": format!("p{i}"), "name": name, "version": version, "purl": purl(kind, name, version) })
        })
        .collect();
    let refs: Vec<String> = index.values().map(|i| format!("p{i}")).collect();
    serde_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": { "component": { "type": "application", "name": "secpipe-scan", "bom-ref": "scan" } },
        "components": components,
        "dependencies": [ { "ref": "scan", "dependsOn": refs } ],
    })
}

/// `pkg:<type>/<namespace>/<name>@<version>`, each segment percent-encoded.
fn purl(kind: &str, name: &str, version: &str) -> String {
    fn enc(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    }
    let path: Vec<String> = name.split('/').filter(|s| !s.is_empty()).map(enc).collect();
    format!("pkg:{kind}/{}@{}", path.join("/"), enc(version))
}

fn parse_trivy(bytes: &[u8]) -> Result<HashMap<usize, Vec<Vuln>>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Out {
        #[serde(default)]
        results: Vec<Res>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Res {
        #[serde(default)]
        vulnerabilities: Option<Vec<V>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct V {
        #[serde(rename = "VulnerabilityID", default)]
        id: String,
        #[serde(default)]
        pkg_identifier: Option<PkgId>,
        #[serde(default)]
        severity: String,
        #[serde(default)]
        title: String,
        #[serde(default)]
        fixed_version: String,
        #[serde(rename = "PrimaryURL", default)]
        url: String,
    }
    #[derive(Deserialize)]
    struct PkgId {
        #[serde(rename = "BOMRef", default)]
        bom_ref: String,
    }
    let out: Out = serde_json::from_slice(bytes).context("parsing Trivy output")?;
    let mut map: HashMap<usize, BTreeMap<String, Vuln>> = HashMap::new();
    for v in out.results.into_iter().flat_map(|r| r.vulnerabilities.unwrap_or_default()) {
        let Some(i) = v.pkg_identifier.as_ref().and_then(|p| p.bom_ref.strip_prefix('p')).and_then(|s| s.parse().ok()) else { continue };
        if v.id.is_empty() {
            continue;
        }
        map.entry(i).or_default().entry(v.id.clone()).or_insert(Vuln {
            id: v.id,
            severity: if v.severity.is_empty() { "UNKNOWN".into() } else { v.severity.to_uppercase() },
            title: v.title,
            fixed: v.fixed_version,
            url: v.url,
        });
    }
    Ok(map.into_iter().map(|(k, v)| (k, v.into_values().collect())).collect())
}

fn rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn fix_hint(p: &Package) -> String {
    match p.kind {
        "composer" => format!("composer update {} --with-all-dependencies", p.name),
        "npm" => format!("update {0} with your package manager (npm/pnpm/yarn/bun update {0})", p.name),
        "pypi" => format!("uv lock --upgrade-package {0}   (or: pip install -U '{0}', then update the pin)", p.name),
        "cargo" => format!("cargo update -p {}", p.name),
        _ => format!("upgrade {} to a fixed version", p.name),
    }
}

/// One finding per project and package, key `<project path>:<type>/<name>`. Critical/high
/// advisories = error, medium = warning, else info.
fn vuln_finding(path: &str, p: &Package, vulns: &[Vuln]) -> Finding {
    let mut vs: Vec<&Vuln> = vulns.iter().collect();
    vs.sort_by(|a, b| rank(&b.severity).cmp(&rank(&a.severity)).then_with(|| a.id.cmp(&b.id)));
    let severity = match vs.first().map(|v| rank(&v.severity)).unwrap_or(0) {
        3..=4 => Severity::Error,
        2 => Severity::Warning,
        _ => Severity::Info,
    };
    let fixed: BTreeSet<&str> = vs.iter().flat_map(|v| v.fixed.split(',')).map(str::trim).filter(|s| !s.is_empty()).collect();
    let n = vs.len();
    let mut d = format!("{} {} ({}) in {path} has {n} known vulnerabilit{}.\n", p.name, p.version, p.source, if n == 1 { "y" } else { "ies" });
    if fixed.is_empty() {
        d.push_str("Fixed in: no fixed release yet\n");
    } else {
        d.push_str(&format!("Fixed in: {}\nFix: {}\n", fixed.iter().copied().collect::<Vec<_>>().join(", "), fix_hint(p)));
    }
    d.push_str(&format!("Silence: [scan] ignore = [\"{}/{}\"]\n\n", p.kind, p.name));
    for v in &vs {
        let fix = if v.fixed.is_empty() { "no fix".to_string() } else { format!("fixed in {}", v.fixed) };
        d.push_str(&format!("{:<8} {}  {fix}\n         {}\n", v.severity, v.id, v.title));
        if !v.url.is_empty() {
            d.push_str(&format!("         {}\n", v.url));
        }
    }
    let worst = vs.first().map(|v| v.severity.to_lowercase()).unwrap_or_default();
    Finding {
        check: VULNS.into(),
        key: format!("{path}:{}/{}", p.kind, p.name),
        severity,
        title: format!("{} {}: {n} vulnerabilit{} (worst: {worst}{})", p.name, p.version, if n == 1 { "y" } else { "ies" }, if fixed.is_empty() { ", no fix yet" } else { "" }),
        details: util::truncate(&d, 6000),
    }
}

// ---------------------------------------------------------------- output

fn print(r: &ScanReport, details: bool) {
    if r.projects.is_empty() {
        println!("no projects found under {}", r.roots.join(", "));
    }
    for p in &r.projects {
        let mut tags = vec![];
        if let Some(repo) = &p.repo {
            tags.push(match p.subdir.as_deref() {
                Some(s) if !s.is_empty() => format!("{repo} [{s}]"),
                _ => repo.clone(),
            });
        }
        tags.push(p.kinds.join(", "));
        tags.push(format!("{} packages", p.packages.len()));
        println!("{}  ({})", p.path, tags.into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" · "));
        if p.findings.is_empty() {
            println!("    ok");
        }
        for f in &p.findings {
            println!("    {:<7} {}", f.severity.as_str(), f.title);
            if details {
                for l in f.details.lines() {
                    println!("            {l}");
                }
            }
        }
    }
    for e in &r.errors {
        eprintln!("unreadable: {e}");
    }
    if r.truncated {
        eprintln!("note: stopped after 20,000 directories; narrow the paths or set [scan] skip_paths");
    }
    let all: Vec<&Finding> = r.projects.iter().flat_map(|p| &p.findings).collect();
    let count = |s: Severity| all.iter().filter(|f| f.severity == s).count();
    let packages: usize = r.projects.iter().map(|p| p.packages.len()).sum();
    println!(
        "\n{} project(s), {packages} package(s), {} finding(s): {} error, {} warning, {} info",
        r.projects.len(),
        all.len(),
        count(Severity::Error) + count(Severity::Fatal),
        count(Severity::Warning),
        count(Severity::Info)
    );
    match (r.vulns_source, &r.vulns_note) {
        ("none", Some(note)) => println!("vulnerabilities: not checked ({note})"),
        (src, Some(note)) => println!("vulnerabilities: matched by {src} (note: {note})"),
        (src, None) => println!("vulnerabilities: matched by {}", if src == "server" { "the secpipe server (inventory uploaded)" } else { src }),
    }
    if !details && !all.is_empty() {
        println!("details and fixes: secpipe scan --details");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remotes() {
        for (url, want) in [
            ("git@github.com:Acme/shop.git", Some("github.com/Acme/shop")),
            ("https://github.com/Acme/shop.git", Some("github.com/Acme/shop")),
            ("https://user:ghp_secret@GitHub.com/Acme/shop/", Some("github.com/Acme/shop")),
            ("ssh://git@git.example.com:2222/team/sub/app.git", Some("git.example.com/team/sub/app")),
            ("/srv/git/app.git", None),
            ("../app", None),
            ("file:///srv/git/app.git", None),
        ] {
            assert_eq!(normalize_remote(url).as_deref(), want, "{url}");
        }
        let cfg = "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://example.com/up/app.git\n[remote \"origin\"]\n\turl = git@example.com:me/app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n";
        assert_eq!(remote_url(cfg).as_deref(), Some("git@example.com:me/app.git"));
        assert_eq!(remote_url("[core]\n\tbare = false\n"), None);
    }

    #[test]
    fn repo_identity() {
        let root = std::env::temp_dir().join(format!("secpipe-scan-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("mono/.git")).unwrap();
        std::fs::create_dir_all(root.join("mono/services/api")).unwrap();
        std::fs::write(root.join("mono/.git/config"), "[remote \"origin\"]\n\turl = git@example.com:acme/mono.git\n").unwrap();
        assert_eq!(repo_of(&root.join("mono/services/api")), Some(("example.com/acme/mono".into(), "services/api".into())));
        assert_eq!(repo_of(&root.join("mono")), Some(("example.com/acme/mono".into(), String::new())));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ignore_rules() {
        let ig = vec!["npm/lodash".to_string(), "laravel-debug:/p/shop".to_string()];
        assert!(ignored(&ig, "/p/shop:npm/lodash"));
        assert!(ignored(&ig, "laravel-debug:/p/shop"));
        assert!(!ignored(&ig, "/p/shop:npm/xlodash"));
        assert!(!ignored(&ig, "/p/shop:npm/lodash-es"));
    }

    #[test]
    fn trivy_to_findings() {
        let out = br#"{"Results":[{"Target":"x","Vulnerabilities":[
          {"VulnerabilityID":"CVE-2022-0001","PkgIdentifier":{"PURL":"pkg:cargo/time@0.1.0","BOMRef":"p0"},
           "InstalledVersion":"0.1.0","FixedVersion":"0.2.23","Severity":"HIGH","Title":"segfault","PrimaryURL":"https://x/1"},
          {"VulnerabilityID":"CVE-2022-0002","PkgIdentifier":{"BOMRef":"p0"},"FixedVersion":"0.2.0","Severity":"MEDIUM","Title":"t2"}]},
          {"Target":"y"}]}"#;
        let vulns = parse_trivy(out).unwrap();
        let pkg = Package { kind: "cargo", name: "time".into(), version: "0.1.0".into(), source: "Cargo.lock".into() };
        let f = vuln_finding("/p/app", &pkg, &vulns[&0]);
        assert_eq!(f.key, "/p/app:cargo/time");
        assert_eq!(f.severity, Severity::Error);
        assert_eq!(f.title, "time 0.1.0: 2 vulnerabilities (worst: high)");
        assert!(f.details.contains("Fixed in: 0.2.0, 0.2.23"));
        assert!(f.details.contains("Fix: cargo update -p time"));
        assert_eq!(purl("npm", "@babel/core", "7.0.0"), "pkg:npm/%40babel/core@7.0.0");
    }
}
