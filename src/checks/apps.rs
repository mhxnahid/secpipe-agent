//! `apps`: application projects on the host (PHP/Laravel, Node, Python, Rust).
//!
//! Collects each project's package inventory from lockfiles and virtualenvs, so a secpipe
//! server can match it against vulnerability databases, and flags risky Laravel / `.env`
//! settings. Read-only: only reads files, never runs project code or package managers.
use super::Ctx;
use crate::config::AppsCfg;
use crate::model::{Outcome, Severity::*};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Larger files are skipped (and listed in `errors`).
const MAX_FILE: u64 = 25 * 1024 * 1024;
/// Discovery stops after visiting this many directories.
const MAX_DIRS: usize = 20_000;
/// Files that make a directory a project.
const MARKERS: &[&str] = &[
    "composer.lock",
    "composer.json",
    "artisan",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "pyproject.toml",
];
/// Directories never descended into during discovery.
const NO_DESCEND: &[&str] = &["vendor", "node_modules", "storage", "__pycache__", "site-packages", "target"];
/// Virtualenv directory names inspected inside a project.
const VENVS: &[&str] = &["venv", ".venv", "env"];
/// APP_ENV values where APP_DEBUG=true is expected.
const DEV_ENVS: &[&str] = &["local", "development", "dev", "testing"];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Package {
    /// Package URL type: composer, npm, pypi, cargo.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub name: String,
    pub version: String,
    /// File or directory (relative to the project) it was read from.
    pub source: String,
}

#[derive(Debug, Serialize)]
pub struct Project {
    pub path: String,
    /// laravel, php, node, python, rust
    pub kinds: Vec<&'static str>,
    pub packages: Vec<Package>,
}

pub fn run(ctx: &Ctx) -> anyhow::Result<Outcome> {
    let cfg = &ctx.cfg.checks.apps;
    if !cfg.discover && cfg.paths.is_empty() {
        return Ok(Outcome::skip("discovery is off and no project paths are configured"));
    }
    let mut o = Outcome::default();
    let mut errors: Vec<String> = vec![];
    let (dirs, truncated) = find_projects(cfg);
    let mut projects = vec![];
    for dir in &dirs {
        let p = inspect(dir, cfg.include_dev, &mut errors);
        config_findings(dir, &p.kinds, &mut o);
        projects.push(p);
    }
    o.findings.retain(|f| !cfg.ignore.contains(&f.key));
    o.set("projects", &projects);
    o.set("errors", &errors);
    o.set("truncated", truncated);
    Ok(o)
}

// ---------------------------------------------------------------- discovery

fn skipped(p: &Path, cfg: &AppsCfg) -> bool {
    cfg.skip_paths.iter().any(|s| p.starts_with(s))
}

/// Explicit paths plus projects discovered under the roots. Returns (sorted dirs, truncated?).
pub(crate) fn find_projects(cfg: &AppsCfg) -> (Vec<PathBuf>, bool) {
    let mut found: BTreeSet<PathBuf> = cfg
        .paths
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_dir() && !skipped(p, cfg))
        .collect();
    let mut truncated = false;
    if cfg.discover {
        let mut visited = 0usize;
        'roots: for root in &cfg.roots {
            let mut stack = vec![(PathBuf::from(root), 0usize)];
            while let Some((dir, depth)) = stack.pop() {
                if skipped(&dir, cfg) {
                    continue;
                }
                visited += 1;
                if visited > MAX_DIRS {
                    truncated = true;
                    break 'roots;
                }
                let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                let mut names = vec![];
                let mut subdirs = vec![];
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    // file_type() does not follow symlinks
                    if e.file_type().is_ok_and(|t| t.is_dir()) {
                        subdirs.push(name.clone());
                    }
                    names.push(name);
                }
                if names.iter().any(|n| n == "pyvenv.cfg") {
                    continue; // a virtualenv, not a project
                }
                if names.iter().any(|n| MARKERS.contains(&n.as_str()) || is_requirements(n)) {
                    found.insert(dir.clone());
                }
                if depth >= cfg.max_depth {
                    continue;
                }
                let in_bootstrap = dir.file_name().is_some_and(|n| n == "bootstrap");
                for s in subdirs {
                    if s.starts_with('.') || NO_DESCEND.contains(&s.as_str()) || (in_bootstrap && s == "cache") {
                        continue;
                    }
                    stack.push((dir.join(s), depth + 1));
                }
            }
        }
    }
    (found.into_iter().collect(), truncated)
}

fn is_requirements(name: &str) -> bool {
    name.starts_with("requirements") && name.ends_with(".txt")
}

// ---------------------------------------------------------------- inventory

fn read_capped(p: &Path, errors: &mut Vec<String>) -> Option<Vec<u8>> {
    let m = std::fs::metadata(p).ok()?;
    if m.len() > MAX_FILE {
        errors.push(format!("{}: larger than 25 MB, skipped", p.display()));
        return None;
    }
    match std::fs::read(p) {
        Ok(b) => Some(b),
        Err(e) => {
            errors.push(format!("{}: {e}", p.display()));
            None
        }
    }
}

/// (name, version) pairs from one source file.
type Parsed = anyhow::Result<Vec<(String, String)>>;

pub(crate) fn inspect(dir: &Path, include_dev: bool, errors: &mut Vec<String>) -> Project {
    let has = |f: &str| dir.join(f).exists();
    let mut pkgs: BTreeMap<(&'static str, String, String), String> = BTreeMap::new();
    let mut add = |kind: &'static str, source: &str, parsed: Parsed, errors: &mut Vec<String>| match parsed {
        Ok(list) => {
            for (name, version) in list {
                if !name.is_empty() && !version.is_empty() {
                    pkgs.entry((kind, name, version)).or_insert_with(|| source.to_string());
                }
            }
        }
        Err(e) => errors.push(format!("{}/{source}: {e:#}", dir.display())),
    };
    let file = |rel: &str, errors: &mut Vec<String>| read_capped(&dir.join(rel), errors);

    // PHP
    if let Some(b) = file("composer.lock", errors) {
        add("composer", "composer.lock", parse_composer_lock(&b, include_dev), errors);
    } else if let Some(b) = file("vendor/composer/installed.json", errors) {
        add("composer", "vendor/composer/installed.json", parse_composer_installed(&b, include_dev), errors);
    }
    // Node
    for f in ["package-lock.json", "npm-shrinkwrap.json"] {
        if let Some(b) = file(f, errors) {
            add("npm", f, parse_package_lock(&b, include_dev), errors);
        }
    }
    if let Some(b) = file("pnpm-lock.yaml", errors) {
        add("npm", "pnpm-lock.yaml", Ok(parse_pnpm_lock(&String::from_utf8_lossy(&b), include_dev)), errors);
    }
    if let Some(b) = file("yarn.lock", errors) {
        add("npm", "yarn.lock", Ok(parse_yarn_lock(&String::from_utf8_lossy(&b))), errors);
    }
    if let Some(b) = file("bun.lock", errors) {
        add("npm", "bun.lock", Ok(parse_bun_lock(&String::from_utf8_lossy(&b))), errors);
    }
    // Rust
    if let Some(b) = file("Cargo.lock", errors) {
        add("cargo", "Cargo.lock", parse_cargo_lock(&String::from_utf8_lossy(&b)), errors);
    }
    // Python
    for (f, uv) in [("poetry.lock", false), ("uv.lock", true)] {
        if let Some(b) = file(f, errors) {
            add("pypi", f, parse_toml_lock(&String::from_utf8_lossy(&b), uv), errors);
        }
    }
    if let Some(b) = file("Pipfile.lock", errors) {
        add("pypi", "Pipfile.lock", parse_pipfile_lock(&b, include_dev), errors);
    }
    let mut reqs: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| is_requirements(n)).collect())
        .unwrap_or_default();
    reqs.sort();
    for f in &reqs {
        if let Some(b) = file(f, errors) {
            add("pypi", f, Ok(parse_requirements(&String::from_utf8_lossy(&b))), errors);
        }
    }
    let mut venv_found = false;
    for v in VENVS {
        let lib = dir.join(v).join("lib");
        let Ok(rd) = std::fs::read_dir(&lib) else { continue };
        for py in rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("python")) {
            let sp = py.path().join("site-packages");
            let Ok(entries) = std::fs::read_dir(&sp) else { continue };
            venv_found = true;
            let names: Vec<String> = entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            let source = format!("{v}/lib/{}/site-packages", py.file_name().to_string_lossy());
            add("pypi", &source, Ok(names.iter().filter_map(|n| dist_info(n)).collect()), errors);
        }
    }

    let mut kinds = vec![];
    if has("artisan") {
        kinds.push("laravel");
    }
    if has("composer.json") || has("composer.lock") || has("vendor/composer/installed.json") {
        kinds.push("php");
    }
    if ["package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"].iter().any(|f| has(f)) {
        kinds.push("node");
    }
    if venv_found || !reqs.is_empty() || ["pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock", "Pipfile", "manage.py"].iter().any(|f| has(f)) {
        kinds.push("python");
    }
    if has("Cargo.lock") {
        kinds.push("rust");
    }
    Project {
        path: dir.display().to_string(),
        kinds,
        packages: pkgs.into_iter().map(|((kind, name, version), source)| Package { kind, name, version, source }).collect(),
    }
}

#[derive(Deserialize)]
struct NameVer {
    name: String,
    #[serde(default)]
    version: String,
}

fn parse_composer_lock(b: &[u8], include_dev: bool) -> Parsed {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        packages: Option<Vec<NameVer>>,
        #[serde(default, rename = "packages-dev")]
        packages_dev: Option<Vec<NameVer>>,
    }
    let l: Lock = serde_json::from_slice(b)?;
    let mut out: Vec<NameVer> = l.packages.unwrap_or_default();
    if include_dev {
        out.extend(l.packages_dev.unwrap_or_default());
    }
    Ok(out.into_iter().map(|p| (p.name, p.version)).collect())
}

fn parse_composer_installed(b: &[u8], include_dev: bool) -> Parsed {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Installed {
        V2 {
            packages: Vec<NameVer>,
            #[serde(default, rename = "dev-package-names")]
            dev: Vec<String>,
        },
        V1(Vec<NameVer>),
    }
    Ok(match serde_json::from_slice(b)? {
        Installed::V2 { packages, dev } => packages
            .into_iter()
            .filter(|p| include_dev || !dev.contains(&p.name))
            .map(|p| (p.name, p.version))
            .collect(),
        Installed::V1(v) => v.into_iter().map(|p| (p.name, p.version)).collect(),
    })
}

fn parse_package_lock(b: &[u8], include_dev: bool) -> Parsed {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        packages: Option<HashMap<String, Pkg>>,
        #[serde(default)]
        dependencies: Option<HashMap<String, Dep>>,
    }
    #[derive(Deserialize)]
    struct Pkg {
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        dev: bool,
        #[serde(default, rename = "devOptional")]
        dev_optional: bool,
        #[serde(default)]
        link: bool,
    }
    #[derive(Deserialize)]
    struct Dep {
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        dev: bool,
        #[serde(default)]
        dependencies: Option<HashMap<String, Dep>>,
    }
    fn walk(deps: HashMap<String, Dep>, include_dev: bool, out: &mut Vec<(String, String)>) {
        for (name, d) in deps {
            if d.dev && !include_dev {
                continue;
            }
            if let Some(v) = d.version.filter(|v| plain_version(v)) {
                out.push((name, v));
            }
            if let Some(sub) = d.dependencies {
                walk(sub, include_dev, out);
            }
        }
    }
    let l: Lock = serde_json::from_slice(b)?;
    let mut out = vec![];
    if let Some(pkgs) = l.packages {
        // lockfileVersion 2/3: keys are install paths, e.g. "node_modules/@babel/core"
        for (path, p) in pkgs {
            let Some((_, name)) = path.rsplit_once("node_modules/") else { continue }; // root / workspaces
            if p.link || ((p.dev || p.dev_optional) && !include_dev) {
                continue;
            }
            if let Some(v) = p.version.filter(|v| plain_version(v)) {
                out.push((name.to_string(), v));
            }
        }
    } else if let Some(deps) = l.dependencies {
        walk(deps, include_dev, &mut out); // lockfileVersion 1
    }
    Ok(out)
}

/// Registry versions only (not git/file/URL specs).
fn plain_version(v: &str) -> bool {
    !v.is_empty() && !v.contains(':') && !v.contains('/')
}

/// `name@version` → (name, version); scoped names keep their leading `@`.
fn split_at_version(spec: &str) -> Option<(&str, &str)> {
    let i = spec.get(1..)?.rfind('@')? + 1;
    Some((&spec[..i], &spec[i + 1..]))
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(|c| c == '"' || c == '\'')
}

/// pnpm-lock.yaml, lockfile v5 to v9: the keys of the top-level `packages:` map.
/// v5 `/name/1.2.3_peer`, v6 `/name@1.2.3(peer)`, v9 `name@1.2.3`. Read line by line (the
/// agent carries no YAML parser). `dev: true` entries (v5/v6) need `include_dev`; v9 does not
/// mark them, so all of its packages are listed.
fn parse_pnpm_lock(s: &str, include_dev: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![];
    let mut in_packages = false;
    let mut current_is_entry = false;
    for line in s.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if let Some(key) = line.strip_prefix("  ").filter(|l| !l.starts_with(' ')).and_then(|l| l.trim_end().strip_suffix(':')) {
            current_is_entry = false;
            let key = unquote(key);
            let key = key.strip_prefix('/').unwrap_or(key);
            let key = key.split('(').next().unwrap_or("");
            let pair = match split_at_version(key) {
                Some(p) => Some(p),
                None => key.rsplit_once('/'), // v5
            };
            if let Some((name, ver)) = pair {
                let ver = ver.split('_').next().unwrap_or("");
                if !name.is_empty() && plain_version(ver) && !name.contains(':') {
                    out.push((name.to_string(), ver.to_string()));
                    current_is_entry = true;
                }
            }
        } else if current_is_entry && !include_dev && line.trim() == "dev: true" {
            out.pop();
            current_is_entry = false;
        }
    }
    out
}

/// yarn.lock, classic (v1) and berry (v2+). Dev dependencies are not marked: all are listed.
fn parse_yarn_lock(s: &str) -> Vec<(String, String)> {
    const LOCAL: &[&str] = &["@workspace:", "@portal:", "@link:", "@file:"];
    let mut out = vec![];
    let mut name: Option<String> = None;
    for line in s.lines() {
        if !line.starts_with(' ') {
            name = None;
            let Some(head) = line.trim_end().strip_suffix(':') else { continue };
            if head.starts_with('#') || head == "__metadata" {
                continue;
            }
            let spec = unquote(head.split(',').next().unwrap_or(""));
            if LOCAL.iter().any(|l| spec.contains(l)) {
                continue;
            }
            name = spec.get(1..).and_then(|r| r.find('@')).map(|i| spec[..i + 1].to_string());
        } else if let Some(rest) = line.strip_prefix("  version") {
            let ver = unquote(rest.trim_start_matches(':'));
            if let Some(n) = name.take().filter(|_| plain_version(ver)) {
                out.push((n, ver.to_string()));
            }
        }
    }
    out
}

/// bun.lock (text format, JSON with trailing commas): the first string of each entry in
/// `"packages"` is `name@version`. The binary `bun.lockb` is not read.
fn parse_bun_lock(s: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut in_packages = false;
    for line in s.lines() {
        let t = line.trim();
        if !in_packages {
            in_packages = t.starts_with("\"packages\": {");
            continue;
        }
        if t == "}" || t == "}," {
            break;
        }
        let Some(spec) = t.split_once("\": [\"").and_then(|(_, r)| r.split('"').next()) else { continue };
        if let Some((name, ver)) = split_at_version(spec).filter(|(_, v)| plain_version(v)) {
            out.push((name.to_string(), ver.to_string()));
        }
    }
    out
}

/// Cargo.lock: crates from a registry. Workspace members and path/git dependencies have no
/// registry `source` and are skipped.
fn parse_cargo_lock(s: &str) -> Parsed {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Pkg>,
    }
    #[derive(Deserialize)]
    struct Pkg {
        name: String,
        #[serde(default)]
        version: String,
        #[serde(default)]
        source: Option<String>,
    }
    let l: Lock = toml::from_str(s)?;
    Ok(l.package
        .into_iter()
        .filter(|p| p.source.as_deref().is_some_and(|s| s.starts_with("registry+") || s.starts_with("sparse+")))
        .map(|p| (p.name, p.version))
        .collect())
}

fn parse_toml_lock(s: &str, uv: bool) -> Parsed {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Pkg>,
    }
    #[derive(Deserialize)]
    struct Pkg {
        name: String,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        source: Option<toml::Table>,
    }
    let l: Lock = toml::from_str(s)?;
    Ok(l.package
        .into_iter()
        .filter(|p| !(uv && p.source.as_ref().is_some_and(|s| s.contains_key("editable") || s.contains_key("virtual"))))
        .filter_map(|p| Some((pep503(&p.name), p.version?)))
        .collect())
}

fn parse_pipfile_lock(b: &[u8], include_dev: bool) -> Parsed {
    #[derive(Deserialize)]
    struct Lock {
        #[serde(default)]
        default: HashMap<String, Entry>,
        #[serde(default)]
        develop: HashMap<String, Entry>,
    }
    #[derive(Deserialize)]
    struct Entry {
        #[serde(default)]
        version: Option<String>,
    }
    let l: Lock = serde_json::from_slice(b)?;
    let mut sections = vec![l.default];
    if include_dev {
        sections.push(l.develop);
    }
    Ok(sections
        .into_iter()
        .flatten()
        .filter_map(|(n, e)| Some((pep503(&n), e.version?.trim_start_matches("==").to_string())))
        .collect())
}

/// Exact pins only (`name==1.2.3`); ranges say nothing about what is installed.
fn parse_requirements(s: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for raw in s.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') || line.contains("://") || line.starts_with("git+") {
            continue;
        }
        let line = line.split(" #").next().unwrap_or("").split(';').next().unwrap_or("").trim();
        if line.contains("===") {
            continue;
        }
        let Some((name, ver)) = line.split_once("==") else { continue };
        let name = name.split('[').next().unwrap_or("").trim();
        let ver = ver.split_whitespace().next().unwrap_or("").trim_end_matches('\\').trim();
        let name_ok = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
        if name_ok && !ver.is_empty() && !ver.contains('*') && !ver.contains(',') {
            out.push((pep503(name), ver.to_string()));
        }
    }
    out
}

/// `Django-3.2.0.dist-info` → ("django", "3.2.0")
fn dist_info(dir_name: &str) -> Option<(String, String)> {
    let stem = dir_name.strip_suffix(".dist-info")?;
    let (name, version) = stem.rsplit_once('-')?;
    (!name.is_empty() && !version.is_empty()).then(|| (pep503(name), version.to_string()))
}

/// PEP 503 name normalization: lowercase, runs of `-`, `_`, `.` become one `-`.
fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut sep = false;
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

// ---------------------------------------------------------------- config findings

/// Minimal dotenv parser: KEY=VALUE, optional `export`, quotes, comments.
fn parse_env(s: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for raw in s.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        let val = match v.chars().next() {
            Some(q @ ('"' | '\'')) => v[1..].split(q).next().unwrap_or("").to_string(),
            _ => v.split(" #").next().unwrap_or("").trim().to_string(),
        };
        m.insert(k.trim().to_string(), val);
    }
    m
}

fn mode(p: &Path) -> Option<u32> {
    std::fs::metadata(p).ok().map(|m| m.permissions().mode())
}

pub(crate) fn config_findings(dir: &Path, kinds: &[&str], o: &mut Outcome) {
    let d = dir.display();
    let laravel = kinds.contains(&"laravel");
    let env_path = dir.join(".env");
    if let Some(m) = mode(&env_path) {
        if m & 0o004 != 0 {
            o.add(
                format!("env-readable:{d}"),
                Warning,
                format!("{d}/.env is readable by every user"),
                format!(
                    "Mode {:o}. Any local user or compromised service can read the app's secrets.\n\
                     Verify: stat -c '%a %U:%G' {d}/.env\n\
                     Fix: chmod 640 {d}/.env (owner = deploy user, group = the web server's group)",
                    m & 0o777
                ),
            );
        }
        if laravel {
            let text = std::fs::read(&env_path).ok().filter(|b| b.len() < 1024 * 1024).map(|b| String::from_utf8_lossy(&b).into_owned());
            if let Some(env) = text.map(|t| parse_env(&t)) {
                let app_env = env.get("APP_ENV").map(|s| s.to_lowercase()).unwrap_or_default();
                let debug = env.get("APP_DEBUG").is_some_and(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "(true)"));
                if debug && !DEV_ENVS.contains(&app_env.as_str()) {
                    o.add(
                        format!("laravel-debug:{d}"),
                        Error,
                        format!("Laravel debug mode is on in {d}"),
                        format!(
                            "APP_DEBUG=true with APP_ENV={}. Error pages show stack traces, queries and environment \
                             values (database passwords, keys) to anyone who triggers an error.\n\
                             Verify: grep -E '^APP_(ENV|DEBUG)=' {d}/.env\n\
                             Fix: set APP_DEBUG=false, then run php artisan config:cache in {d}",
                            if app_env.is_empty() { "(unset)" } else { app_env.as_str() }
                        ),
                    );
                }
                if env.get("APP_KEY").is_none_or(|k| k.is_empty()) {
                    o.add(
                        format!("app-key:{d}"),
                        Warning,
                        format!("Laravel APP_KEY is not set in {d}"),
                        format!(
                            "Without APP_KEY, encryption and signed cookies/URLs are broken or insecure.\n\
                             Verify: grep -c '^APP_KEY=.' {d}/.env\n\
                             Fix: php artisan key:generate in {d} (existing encrypted data needs the old key)"
                        ),
                    );
                }
            }
        }
    }
    if laravel || kinds.contains(&"php") {
        let exposed: Vec<&str> = ["public/.env", "public/.git"].into_iter().filter(|f| dir.join(f).exists()).collect();
        if !exposed.is_empty() {
            o.add(
                format!("public-secrets:{d}"),
                Error,
                format!("Secrets inside the web root of {d}"),
                format!(
                    "{} exist under {d}/public, which the web server serves. They may be downloadable.\n\
                     Verify: ls -la {d}/public/.env {d}/public/.git; curl -sI https://<site>/.env\n\
                     Fix: remove them from public/ (keep .env in the project root; deploy without .git)",
                    exposed.join(" and ")
                ),
            );
        }
    }
    if laravel {
        if let Some(m) = mode(&dir.join("storage")).filter(|m| m & 0o002 != 0) {
            o.add(
                format!("storage-world-writable:{d}"),
                Warning,
                format!("{d}/storage is writable by every user"),
                format!(
                    "Mode {:o}. Any local user can plant files the app will read or serve (sessions, cache, views).\n\
                     Verify: stat -c '%a %U:%G' {d}/storage\n\
                     Fix: chmod -R o-w {d}/storage (give the web server's group write access instead, e.g. 775)",
                    m & 0o777
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sorted(mut v: Vec<(String, String)>) -> Vec<(String, String)> {
        v.sort();
        v
    }
    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn composer_lock() {
        let j = br#"{"packages":[{"name":"laravel/framework","version":"v8.0.0","description":"x"}],
                     "packages-dev":[{"name":"phpunit/phpunit","version":"9.5.0"}]}"#;
        assert_eq!(parse_composer_lock(j, false).unwrap(), pairs(&[("laravel/framework", "v8.0.0")]));
        assert_eq!(parse_composer_lock(j, true).unwrap().len(), 2);
        assert!(parse_composer_lock(br#"{"packages":[],"packages-dev":null}"#, true).unwrap().is_empty());
    }

    #[test]
    fn composer_installed() {
        let v2 = br#"{"packages":[{"name":"a/b","version":"1.0.0"},{"name":"c/d","version":"2.0.0"}],"dev":true,"dev-package-names":["c/d"]}"#;
        assert_eq!(parse_composer_installed(v2, false).unwrap(), pairs(&[("a/b", "1.0.0")]));
        assert_eq!(parse_composer_installed(v2, true).unwrap().len(), 2);
        let v1 = br#"[{"name":"a/b","version":"1.0.0"}]"#;
        assert_eq!(parse_composer_installed(v1, false).unwrap(), pairs(&[("a/b", "1.0.0")]));
    }

    #[test]
    fn package_lock_v3() {
        let j = br#"{"lockfileVersion":3,"packages":{
            "":{"name":"app","version":"1.0.0"},
            "node_modules/lodash":{"version":"4.17.20"},
            "node_modules/@babel/core":{"version":"7.0.0","dev":true},
            "node_modules/a/node_modules/b":{"version":"2.0.0"},
            "node_modules/opt":{"version":"1.0.0","devOptional":true},
            "node_modules/local":{"link":true,"resolved":"packages/local"},
            "node_modules/gitdep":{"version":"git+ssh://x/y.git#abc"},
            "packages/local":{"version":"0.1.0"}}}"#;
        assert_eq!(sorted(parse_package_lock(j, false).unwrap()), pairs(&[("b", "2.0.0"), ("lodash", "4.17.20")]));
        assert_eq!(
            sorted(parse_package_lock(j, true).unwrap()),
            pairs(&[("@babel/core", "7.0.0"), ("b", "2.0.0"), ("lodash", "4.17.20"), ("opt", "1.0.0")])
        );
    }

    #[test]
    fn package_lock_v1() {
        let j = br#"{"lockfileVersion":1,"dependencies":{
            "express":{"version":"4.17.1","dependencies":{"qs":{"version":"6.7.0"}}},
            "jest":{"version":"26.0.0","dev":true}}}"#;
        assert_eq!(sorted(parse_package_lock(j, false).unwrap()), pairs(&[("express", "4.17.1"), ("qs", "6.7.0")]));
        assert_eq!(parse_package_lock(j, true).unwrap().len(), 3);
    }

    #[test]
    fn poetry_and_uv() {
        let poetry = "[[package]]\nname = \"Django\"\nversion = \"3.2.0\"\n\n[[package]]\nname = \"typing_extensions\"\nversion = \"4.0.0\"\n";
        assert_eq!(parse_toml_lock(poetry, false).unwrap(), pairs(&[("django", "3.2.0"), ("typing-extensions", "4.0.0")]));
        let uv = "version = 1\n[[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n\
                  [[package]]\nname = \"requests\"\nversion = \"2.25.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        assert_eq!(parse_toml_lock(uv, true).unwrap(), pairs(&[("requests", "2.25.0")]));
    }

    #[test]
    fn pnpm_lock() {
        let v9 = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4\n        version: 4.17.21\n\npackages:\n\n  '@babel/core@7.24.0':\n    resolution: {integrity: sha512-x}\n\n  lodash@4.17.21:\n    resolution: {integrity: sha512-y}\n\n  local@file:../local:\n    resolution: {directory: ../local}\n\nsnapshots:\n\n  '@babel/core@7.24.0(supports-color@8.1.1)':\n    dependencies:\n      a: 1.0.0\n";
        assert_eq!(sorted(parse_pnpm_lock(v9, false)), pairs(&[("@babel/core", "7.24.0"), ("lodash", "4.17.21")]));
        let v6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /@types/node@20.1.0:\n    resolution: {integrity: x}\n    dev: true\n\n  /react-dom@18.2.0(react@18.2.0):\n    resolution: {integrity: x}\n    dev: false\n";
        assert_eq!(parse_pnpm_lock(v6, false), pairs(&[("react-dom", "18.2.0")]));
        assert_eq!(parse_pnpm_lock(v6, true).len(), 2);
        let v5 = "lockfileVersion: 5.4\n\npackages:\n\n  /@babel/core/7.1.0:\n    dev: false\n\n  /qs/6.7.0_abc123:\n    dev: false\n";
        assert_eq!(parse_pnpm_lock(v5, false), pairs(&[("@babel/core", "7.1.0"), ("qs", "6.7.0")]));
    }

    #[test]
    fn yarn_lock() {
        let v1 = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.2.0\"\n  resolved \"https://registry.yarnpkg.com/x\"\n\nlodash@^4.17.0:\n  version \"4.17.21\"\n  dependencies:\n    version-thing \"1\"\n";
        assert_eq!(parse_yarn_lock(v1), pairs(&[("@babel/core", "7.2.0"), ("lodash", "4.17.21")]));
        let berry = "__metadata:\n  version: 8\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n\n\"@scope/a@npm:1.0.0, @scope/a@npm:^1.0.0\":\n  version: 1.0.0\n";
        assert_eq!(parse_yarn_lock(berry), pairs(&[("lodash", "4.17.21"), ("@scope/a", "1.0.0")]));
    }

    #[test]
    fn bun_lock() {
        let b = "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\n    \"\": { \"name\": \"app\", },\n  },\n  \"packages\": {\n    \"@types/node\": [\"@types/node@22.1.0\", \"\", { \"dependencies\": { \"undici-types\": \"~6.13.0\" } }, \"sha512-x\"],\n\n    \"lodash\": [\"lodash@4.17.21\", \"\", {}, \"sha512-y\"],\n\n    \"ws\": [\"ws@workspace:packages/ws\"],\n  }\n}\n";
        assert_eq!(parse_bun_lock(b), pairs(&[("@types/node", "22.1.0"), ("lodash", "4.17.21")]));
    }

    #[test]
    fn cargo_lock() {
        let c = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"serde\"]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"x\"\n\n[[package]]\nname = \"forked\"\nversion = \"0.2.0\"\nsource = \"git+https://example.com/forked#abc\"\n";
        assert_eq!(parse_cargo_lock(c).unwrap(), pairs(&[("serde", "1.0.200")]));
    }

    #[test]
    fn pipfile_lock() {
        let j = br#"{"_meta":{"hash":{}},"default":{"Django":{"version":"==3.2.0","hashes":[]}},"develop":{"pytest":{"version":"==6.0.0"}}}"#;
        assert_eq!(parse_pipfile_lock(j, false).unwrap(), pairs(&[("django", "3.2.0")]));
        assert_eq!(parse_pipfile_lock(j, true).unwrap().len(), 2);
    }

    #[test]
    fn requirements() {
        let r = "# comment\nDjango==3.2.0\nrequests[security]==2.25.0 ; python_version > '3.6'\n\
                 Jinja2==2.11.2  # pinned\nflask>=1.0\nnumpy==1.*\n-r base.txt\n-e git+https://x/y.git#egg=y\n\
                 urllib3==1.26.0 \\\n    --hash=sha256:abc\nweird===1.0\nzope.interface==5.0\n";
        assert_eq!(
            parse_requirements(r),
            pairs(&[("django", "3.2.0"), ("requests", "2.25.0"), ("jinja2", "2.11.2"), ("urllib3", "1.26.0"), ("zope-interface", "5.0")])
        );
    }

    #[test]
    fn dist_info_and_pep503() {
        assert_eq!(dist_info("Django-3.2.0.dist-info"), Some(("django".into(), "3.2.0".into())));
        assert_eq!(dist_info("typing_extensions-4.12.2.dist-info"), Some(("typing-extensions".into(), "4.12.2".into())));
        assert_eq!(dist_info("django"), None);
        assert_eq!(pep503("Foo.Bar__baz-Qux"), "foo-bar-baz-qux");
    }

    #[test]
    fn dotenv() {
        let e = parse_env("# x\nAPP_ENV=production\nexport APP_DEBUG=\"true\"\nAPP_KEY=\nDB_PASSWORD='a b#c'\nX=y # comment\n");
        assert_eq!(e["APP_ENV"], "production");
        assert_eq!(e["APP_DEBUG"], "true");
        assert_eq!(e["APP_KEY"], "");
        assert_eq!(e["DB_PASSWORD"], "a b#c");
        assert_eq!(e["X"], "y");
    }

    #[test]
    fn discovery_and_findings() {
        let base = std::env::temp_dir().join(format!("secpipe-apps-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mk = |p: &str, content: &str| {
            let f = base.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, content).unwrap();
        };
        mk("www/cms/artisan", "");
        mk("www/cms/composer.lock", r#"{"packages":[{"name":"laravel/framework","version":"v8.0.0"}]}"#);
        mk("www/cms/.env", "APP_ENV=production\nAPP_DEBUG=true\nAPP_KEY=base64:x\n");
        mk("www/cms/vendor/foo/composer.json", "{}"); // inside vendor: not a project
        mk("www/cms/node_modules/x/package-lock.json", "{}");
        mk("www/cms/storage/framework/composer.json", "{}");
        mk("www/cms/frontend/package-lock.json", r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#);
        mk("www/.hidden/composer.json", "{}");
        mk("www/api/requirements.txt", "Django==3.2.0\n");
        mk("www/api/venv/pyvenv.cfg", "");
        mk("www/api/venv/lib/python3.11/site-packages/Django-3.2.0.dist-info/METADATA", "");
        mk("www/api/venv/lib/python3.11/site-packages/requests-2.25.0.dist-info/METADATA", "");
        mk("www/api/venv/lib/python3.11/site-packages/requirements.txt", "x==1\n");
        mk("www/deep/a/b/c/d/e/composer.json", "{}"); // beyond max_depth
        mk("www/skipme/composer.json", "{}");
        std::fs::set_permissions(base.join("www/cms/.env"), std::fs::Permissions::from_mode(0o644)).unwrap();

        let cfg = AppsCfg {
            roots: vec![base.join("www").display().to_string()],
            skip_paths: vec![base.join("www/skipme").display().to_string()],
            max_depth: 4,
            ..AppsCfg::default()
        };
        let (dirs, truncated) = find_projects(&cfg);
        let rel: Vec<String> = dirs.iter().map(|d| d.strip_prefix(base.join("www")).unwrap().display().to_string()).collect();
        assert_eq!(rel, ["api", "cms", "cms/frontend"]);
        assert!(!truncated);

        let mut errors = vec![];
        let api = inspect(&dirs[0], false, &mut errors);
        assert_eq!(api.kinds, ["python"]);
        let got: Vec<(String, String)> = api.packages.iter().map(|p| (p.name.clone(), p.version.clone())).collect();
        assert_eq!(got, pairs(&[("django", "3.2.0"), ("requests", "2.25.0")]));
        assert_eq!(api.packages[0].source, "requirements.txt"); // first source wins

        let cms = inspect(&dirs[1], false, &mut errors);
        assert_eq!(cms.kinds, ["laravel", "php"]);
        assert_eq!(cms.packages[0].kind, "composer");
        let mut o = Outcome::default();
        config_findings(&dirs[1], &cms.kinds, &mut o);
        let keys: Vec<String> = o.findings.iter().map(|f| f.key.split(':').next().unwrap().to_string()).collect();
        assert_eq!(keys, ["env-readable", "laravel-debug"]);
        assert!(!o.findings.iter().any(|f| f.details.contains("base64:x")), "never leak secrets");
        assert!(errors.is_empty(), "{errors:?}");
        std::fs::remove_dir_all(&base).unwrap();
    }
}
