mod checks;
mod config;
mod configure;
mod model;
mod procfs;
mod report;
mod scan;
mod selfupdate;
mod setup;
mod ui;
mod util;

use anyhow::{Context, Result};
use checks::{Ctx, Schedule};
use clap::{Parser, Subcommand};
use config::Config;
use model::{CheckResult, Report, Severity, Status};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "secpipe", version, about = "Lightweight host security checks reporting to Sentry and S3")]
struct Cli {
    /// Config file (conf.d/*.toml next to it is merged on top)
    #[arg(short, long, default_value = config::DEFAULT_CONFIG, global = true)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run all checks for a schedule and report
    Run {
        #[arg(value_enum, default_value = "daily")]
        schedule: Schedule,
        /// Print findings, send nothing
        #[arg(long)]
        dry_run: bool,
        /// Print the full JSON report
        #[arg(long)]
        json: bool,
    },
    /// Run a single check (dry run: nothing is sent)
    Check {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// List available checks
    Checks {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Scan application projects on a development machine or in CI (no root, sends nothing)
    Scan {
        /// Directories to search for projects (default: `[scan] roots`, else the current directory)
        paths: Vec<PathBuf>,
        /// Print the full JSON result
        #[arg(long)]
        json: bool,
        /// Show each finding's details and fix
        #[arg(long)]
        details: bool,
        /// Only list packages and check settings; no vulnerability matching, nothing uploaded
        #[arg(long)]
        no_vulns: bool,
        /// Do not contact the secpipe server even when enrolled (match with a local Trivy)
        #[arg(long)]
        local: bool,
        /// Exit with status 1 when a finding has this severity or worse
        #[arg(long, value_name = "SEVERITY", value_parser = parse_severity)]
        fail_on: Option<Severity>,
    },
    /// Browse `secpipe scan` results in the terminal: rescan, filter, ignore, copy fixes
    Ui {
        /// Scan these directories first (default: show the last result, or scan `[scan] roots`)
        paths: Vec<PathBuf>,
        /// Rescans don't contact the secpipe server (match with a local Trivy)
        #[arg(long)]
        local: bool,
        /// Rescans skip vulnerability matching
        #[arg(long)]
        no_vulns: bool,
    },
    /// Send one test event to Sentry (and a test object to S3 if enabled)
    Test,
    /// Validate config and connectivity
    Doctor,
    /// Print the effective configuration (secrets masked)
    Config,
    /// Interactive setup: Sentry, S3, heartbeat, checks and their options, security updates
    Configure,
    /// Register this host with a secpipe server (central collector)
    Enroll {
        /// Server base URL, e.g. https://secpipe.example.com
        #[arg(long, env = "SECPIPE_SERVER")]
        server: String,
        /// Enroll token from the server's admin UI
        #[arg(long, env = "SECPIPE_ENROLL_TOKEN", hide_env_values = true)]
        token: String,
        /// Host name to register (default: this machine's hostname)
        #[arg(long, env = "SECPIPE_HOST")]
        name: Option<String>,
        /// `server`: scheduled host checks. `workstation`: a development machine that uploads
        /// `secpipe scan` results (no root needed). Default: server as root on Linux, else workstation
        #[arg(long, env = "SECPIPE_KIND", value_parser = ["server", "workstation"])]
        kind: Option<String>,
    },
    /// Upgrade secpipe to the latest release (signed SHA256SUMS + checksum verified)
    Update {
        /// Only show whether an update is available
        #[arg(long)]
        check: bool,
        /// Install this version instead of the latest (also downgrades), e.g. 0.5.1
        #[arg(long, value_name = "VERSION")]
        to: Option<String>,
        /// Also install releases without a signature (those before 0.5.1); checksum only
        #[arg(long)]
        allow_unsigned: bool,
        /// Install the version the secpipe server asked for (run by secpipe-update.service)
        #[arg(long, conflicts_with_all = ["check", "to", "allow_unsigned"])]
        auto: bool,
    },
    /// Configure the host
    Setup {
        #[command(subcommand)]
        what: SetupCmd,
    },
}

#[derive(Subcommand)]
enum SetupCmd {
    /// Enable security-only unattended-upgrades (Debian/Ubuntu)
    Updates {
        /// Allow automatic reboot at this time (HH:MM) when an update requires it.
        #[arg(long)]
        auto_reboot: Option<String>,
    },
    /// Let secpipe install the agent version the secpipe server asks for (signed releases only)
    AutoUpdate {
        /// Turn automatic agent updates off again
        #[arg(long)]
        off: bool,
    },
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    match s.to_lowercase().as_str() {
        "info" => Ok(Severity::Info),
        "warning" => Ok(Severity::Warning),
        "error" => Ok(Severity::Error),
        "fatal" => Ok(Severity::Fatal),
        _ => Err("expected info, warning, error or fatal".into()),
    }
}

/// Config for `secpipe scan`. With the default `-c` and without root, the user's own file
/// (`~/.config/secpipe/config.toml`) is used when it exists; a host config that this user
/// cannot read is not an error (defaults apply).
fn scan_config(path: &std::path::Path) -> Result<Config> {
    if path != std::path::Path::new(config::DEFAULT_CONFIG) || util::is_root() {
        return Config::load(path);
    }
    if let Some(user) = config::user_config().filter(|p| p.exists() || config::conf_dir(p).is_dir()) {
        return Config::load(&user);
    }
    Ok(Config::load(path).unwrap_or_default())
}

/// The host checks read Linux interfaces (/proc, apt, systemd).
fn require_linux(what: &str) -> Result<()> {
    if !cfg!(target_os = "linux") {
        anyhow::bail!("{what} needs Linux. On this machine use `secpipe scan` to check application projects");
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = real_main(cli) {
        eprintln!("error: {e:#}");
        std::process::exit(2);
    }
}

fn real_main(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Checks { json: true } => {
            let v: Vec<_> = checks::ALL
                .iter()
                .map(|c| serde_json::json!({"name": c.name, "about": c.about, "weekly_only": c.weekly_only, "full_only": c.full_only}))
                .collect();
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Cmd::Checks { json: false } => {
            for c in checks::ALL {
                let tags = [c.weekly_only.then_some("weekly"), c.full_only.then_some("full")].into_iter().flatten().collect::<Vec<_>>();
                println!("{:<10} {}{}", c.name, c.about, if tags.is_empty() { String::new() } else { format!(" [{}]", tags.join(",")) });
            }
            Ok(())
        }
        Cmd::Setup { what: SetupCmd::Updates { auto_reboot } } => setup::updates(auto_reboot.as_deref()),
        Cmd::Setup { what: SetupCmd::AutoUpdate { off } } => setup::auto_update(off),
        Cmd::Update { auto: true, .. } => {
            let cfg = Config::load(&cli.config).unwrap_or_default();
            selfupdate::auto(&cfg.host.state_dir)
        }
        Cmd::Update { check, to, allow_unsigned, auto: false } => selfupdate::self_update(check, to.as_deref(), allow_unsigned),
        Cmd::Configure => configure::run(&cli.config),
        Cmd::Enroll { server, token, name, kind } => enroll(&cli.config, &server, &token, name.as_deref(), kind.as_deref()).map(|_| ()),
        Cmd::Scan { paths, json, details, no_vulns, local, fail_on } => {
            let cfg = scan_config(&cli.config)?;
            if !scan::run(&cfg, &scan::Opts { paths, json, details, no_vulns, local, fail_on })? {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Ui { paths, local, no_vulns } => {
            let cfg = scan_config(&cli.config)?;
            ui::run(&cfg, ui::Opts { config: cli.config, paths, local, no_vulns })
        }
        cmd => {
            let cfg = Config::load(&cli.config)?;
            match cmd {
                Cmd::Config => {
                    print!("{}", toml::to_string_pretty(&cfg.redacted())?);
                    Ok(())
                }
                Cmd::Run { schedule, dry_run, json } => {
                    require_linux("`secpipe run`")?;
                    run(&cfg, schedule, dry_run, json)
                }
                Cmd::Check { name, json } => {
                    let c = checks::by_name(&name).with_context(|| format!("unknown check '{name}' (see `secpipe checks`)"))?;
                    if c.name != "apps" {
                        require_linux(&format!("the `{name}` check"))?;
                    }
                    let ctx = Ctx { cfg: &cfg, schedule: Schedule::Weekly };
                    let r = run_check(c, &ctx);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&r)?);
                    } else {
                        print_result(&r);
                    }
                    Ok(())
                }
                Cmd::Test => test(&cfg),
                Cmd::Doctor => doctor(&cfg),
                Cmd::Checks { .. } | Cmd::Setup { .. } | Cmd::Update { .. } | Cmd::Configure | Cmd::Enroll { .. } | Cmd::Scan { .. } | Cmd::Ui { .. } => unreachable!(),
            }
        }
    }
}

fn run_check(c: &checks::Check, ctx: &Ctx) -> CheckResult {
    let t = Instant::now();
    let (status, message, mut findings, data) = match (c.run)(ctx) {
        Ok(o) if o.skipped.is_some() => (Status::Skipped, o.skipped, vec![], o.data),
        Ok(o) if o.findings.is_empty() => (Status::Ok, None, vec![], o.data),
        Ok(o) => (Status::Findings, None, o.findings, o.data),
        Err(e) => (Status::Error, Some(format!("{e:#}")), vec![], Default::default()),
    };
    for f in &mut findings {
        f.check = c.name.to_string();
    }
    CheckResult { name: c.name.to_string(), status, duration_ms: t.elapsed().as_millis(), message, findings, data }
}

fn new_report(cfg: &Config, schedule: Schedule) -> Report {
    let (id, ver, _) = util::os_release();
    Report {
        agent_version: env!("CARGO_PKG_VERSION"),
        host: cfg.host_name(),
        environment: cfg.host.environment.clone(),
        os: format!("{id}-{ver}"),
        kernel: util::kernel_release(),
        arch: std::env::consts::ARCH,
        profile: format!("{:?}", cfg.host.profile).to_lowercase(),
        schedule: schedule.as_str().into(),
        started_at: util::now_rfc3339(),
        duration_ms: 0,
        checks: vec![],
    }
}

fn run(cfg: &Config, schedule: Schedule, dry_run: bool, json: bool) -> Result<()> {
    // one run at a time
    let lock_path = if util::is_root() { PathBuf::from("/run/secpipe.lock") } else { std::env::temp_dir().join("secpipe.lock") };
    let lock = std::fs::File::create(&lock_path).with_context(|| format!("creating {}", lock_path.display()))?;
    if lock.try_lock().is_err() {
        anyhow::bail!("another secpipe run is in progress");
    }

    let t = Instant::now();
    let mut report = new_report(cfg, schedule);
    let ctx = Ctx { cfg, schedule };
    for c in checks::selected(cfg, schedule) {
        let r = run_check(c, &ctx);
        if !json {
            print_result(&r);
        }
        report.checks.push(r);
    }
    report.duration_ms = t.elapsed().as_millis();
    let body = serde_json::to_vec_pretty(&report)?;
    if json {
        println!("{}", String::from_utf8_lossy(&body));
    }

    // keep the last report locally
    let _ = std::fs::create_dir_all(&cfg.host.state_dir);
    let _ = std::fs::write(cfg.host.state_dir.join(format!("last-{}.json", schedule.as_str())), &body);

    if dry_run {
        eprintln!("dry run: nothing sent ({} finding(s))", report.findings().count());
        return Ok(());
    }

    let agent = report::http_agent(cfg.sentry.timeout_secs);
    let mut problems = vec![];
    if let Some(dsn) = &cfg.sentry.dsn {
        let s = report::sentry::Sentry { dsn: report::sentry::Dsn::parse(dsn)?, agent: &agent };
        let mut sent = 0;
        for f in report.findings().filter(|f| f.severity >= cfg.sentry.min_severity) {
            match s.send(&report, f) {
                Ok(code) if (200..300).contains(&code) => sent += 1,
                Ok(code) => problems.push(format!("sentry http {code} for {}:{}", f.check, f.key)),
                Err(e) => problems.push(format!("sentry: {e:#}")),
            }
        }
        eprintln!("sentry: {sent} event(s) sent");
    }
    match report::server::Server::new(cfg, &agent) {
        Ok(Some(srv)) => {
            let outbox = report::server::Outbox::new(&cfg.host.state_dir, cfg.server.outbox_max);
            match report::server::deliver(&srv, &outbox, schedule.as_str(), &body) {
                Ok((m, wanted)) => {
                    eprintln!("server: {m}");
                    if let Some(note) = selfupdate::note_wanted(&cfg.host.state_dir, wanted.as_deref()) {
                        eprintln!("server: {note}");
                    }
                }
                Err(e) => problems.push(format!("server: {e:#}")),
            }
        }
        Ok(None) => {}
        Err(e) => problems.push(format!("server: {e:#}")),
    }
    if cfg.s3.enabled {
        match report::s3::S3::new(cfg, &agent).and_then(|s| s.upload_report(&report.host, schedule.as_str(), &body)) {
            Ok(key) => eprintln!("s3: uploaded {key}"),
            Err(e) => problems.push(format!("s3: {e:#}")),
        }
    }
    if cfg.heartbeat.url.is_some() {
        match report::heartbeat(&agent, &cfg.heartbeat) {
            Ok(code) if (200..300).contains(&code) => eprintln!("heartbeat: ok"),
            Ok(code) => problems.push(format!("heartbeat http {code}")),
            Err(e) => problems.push(format!("heartbeat: {e:#}")),
        }
    }
    if !problems.is_empty() {
        anyhow::bail!("reporting failed:\n  {}", problems.join("\n  "));
    }
    Ok(())
}

fn print_result(r: &CheckResult) {
    let mark = match r.status {
        Status::Ok => "ok",
        Status::Findings => "FINDINGS",
        Status::Skipped => "skipped",
        Status::Error => "ERROR",
    };
    println!("[{mark:^8}] {:<10} ({} ms){}", r.name, r.duration_ms, r.message.as_ref().map(|m| format!(" — {m}")).unwrap_or_default());
    for f in &r.findings {
        println!("    {:<7} {}", f.severity.as_str(), f.title);
    }
}

fn test(cfg: &Config) -> Result<()> {
    let agent = report::http_agent(cfg.sentry.timeout_secs);
    let mut report = new_report(cfg, Schedule::Daily);
    report.schedule = "test".into();
    let f = model::Finding {
        check: "test".into(),
        key: "test".into(),
        severity: Severity::Info,
        title: "secpipe test event".into(),
        details: format!("Delivery test from {} ({}, {}).", report.host, report.os, report.arch),
    };
    let srv = report::server::Server::new(cfg, &agent)?;
    if cfg.sentry.dsn.is_none() && srv.is_none() {
        anyhow::bail!("nothing to test: set sentry.dsn, or enroll with a secpipe server (`secpipe enroll`)");
    }
    if let Some(dsn) = &cfg.sentry.dsn {
        let s = report::sentry::Sentry { dsn: report::sentry::Dsn::parse(dsn)?, agent: &agent };
        println!("sentry: http {}", s.send(&report, &f)?);
    }
    if let Some(srv) = srv {
        let mut r = new_report(cfg, Schedule::Daily);
        r.schedule = "test".into();
        r.checks.push(CheckResult {
            name: "test".into(),
            status: Status::Findings,
            duration_ms: 0,
            message: None,
            findings: vec![f.clone()],
            data: Default::default(),
        });
        match srv.send(&serde_json::to_vec(&r)?) {
            report::server::Delivery::Sent(_) => println!("server: test report accepted by {} (forwarded to the client's Sentry project)", srv.url),
            report::server::Delivery::Rejected(e) | report::server::Delivery::Failed(e) => anyhow::bail!("server: {e}"),
        }
    }
    if cfg.s3.enabled {
        let s3 = report::s3::S3::new(cfg, &agent)?;
        let key = s3.upload_report(&report.host, "test", &serde_json::to_vec_pretty(&report)?)?;
        println!("s3: uploaded {key}");
    }
    Ok(())
}

/// Register with a secpipe server; writes the host token and `conf.d/05-server.toml`.
///
/// A workstation enrolled without root keeps both under `~/.config/secpipe/`, where
/// `secpipe scan` reads its config.
fn enroll(path: &std::path::Path, server: &str, token: &str, name: Option<&str>, kind: Option<&str>) -> Result<report::server::Enrolled> {
    let kind = kind.unwrap_or(if cfg!(target_os = "linux") && util::is_root() { "server" } else { "workstation" });
    let user_path;
    let mut path = path;
    let mut user_dir = false;
    if path == std::path::Path::new(config::DEFAULT_CONFIG) && !util::is_root() {
        if kind != "workstation" {
            anyhow::bail!("run as root: sudo secpipe enroll …  (or --kind workstation for a development machine)");
        }
        user_path = config::user_config().context("no home directory: pass -c <config file>")?;
        path = &user_path;
        user_dir = true;
    }
    let url = url::Url::parse(server.trim()).context("--server must be a URL like https://secpipe.example.com")?;
    let url = url.as_str().trim_end_matches('/').to_string();
    let agent = report::http_agent(20);
    let e = report::server::enroll(&agent, &url, token, name, kind)?;
    std::fs::create_dir_all(config::conf_dir(path))?;
    // token file location from the existing config (default /etc/secpipe/server.token)
    let cfg = Config::from_table(config::merged_table(&config::layer_files(path)?)?).unwrap_or_default();
    let token_file = if user_dir {
        path.with_file_name("server.token")
    } else {
        cfg.server.token_file.clone().unwrap_or_else(|| "/etc/secpipe/server.token".into())
    };
    configure::write_file(&token_file, format!("{}\n", e.token).as_bytes(), 0o600)?;
    let dropin = config::conf_dir(path).join("05-server.toml");
    let token_line = if user_dir { format!("token_file = {}\n", toml::Value::String(token_file.display().to_string())) } else { String::new() };
    configure::write_file(
        &dropin,
        format!(
            "# Written by `secpipe enroll`. Reports go to this secpipe server; the host token is in\n\
             # {}. Re-enroll to change it.\n[server]\nurl = \"{url}\"\n{token_line}",
            token_file.display()
        )
        .as_bytes(),
        0o640,
    )?;
    println!("enrolled with {url} as {}/{}", e.client, e.host);
    println!("wrote {} and {}", dropin.display(), token_file.display());
    Ok(e)
}

fn doctor(cfg: &Config) -> Result<()> {
    let mut ok = true;
    let mut line = |good: bool, what: &str, detail: String| {
        ok &= good;
        println!("[{}] {what}: {detail}", if good { " ok " } else { "FAIL" });
    };
    line(util::is_root(), "running as root", if util::is_root() { "yes".into() } else { "no (process/ssh checks need root)".into() });
    let (id, ver, pretty) = util::os_release();
    line(matches!(id.as_str(), "debian" | "ubuntu"), "os", format!("{pretty} ({id} {ver})"));
    line(true, "host name", cfg.host_name());
    line(true, "profile", format!("{:?}", cfg.host.profile).to_lowercase());
    let agent = report::http_agent(cfg.sentry.timeout_secs);
    let server_mode = cfg.server.url.is_some();
    match &cfg.sentry.dsn {
        None if server_mode => println!("[ -- ] sentry: not set here (alerts go through the secpipe server)"),
        None => line(false, "sentry", "sentry.dsn not set (or enroll with a secpipe server)".into()),
        Some(d) => {
            // Reachability only (TLS + HTTP answer); `secpipe test` proves the key works.
            let dsn = report::sentry::Dsn::parse(d)?;
            match agent.get(&dsn.envelope_url).call() {
                Ok(r) => {
                    let code = r.status().as_u16();
                    line(code < 500, "sentry", format!("{} reachable (http {code}), project {}", dsn.base_url, dsn.project))
                }
                Err(e) => line(false, "sentry", format!("{}: {e}", dsn.base_url)),
            }
        }
    }
    match report::server::Server::new(cfg, &agent) {
        Ok(Some(srv)) => match srv.whoami() {
            Ok((client, host)) => line(true, "server", format!("{} — enrolled as {client}/{host}", srv.url)),
            Err(e) => line(false, "server", format!("{}: {e:#}", srv.url)),
        },
        Ok(None) => println!("[ -- ] server: not enrolled"),
        Err(e) => line(false, "server", format!("{e:#}")),
    }
    let queued = report::server::Outbox::new(&cfg.host.state_dir, cfg.server.outbox_max).pending().len();
    if queued > 0 {
        line(false, "outbox", format!("{queued} report(s) waiting to be sent to the server"));
    }
    if cfg.s3.enabled {
        match report::s3::S3::new(cfg, &agent).and_then(|s| s.check(&cfg.host_name())) {
            Ok(key) => line(true, "s3", format!("{} wrote {}/{key}", cfg.s3.endpoint, cfg.s3.bucket)),
            Err(e) => line(false, "s3", format!("{e:#}")),
        }
    } else {
        println!("[ -- ] s3: disabled");
    }
    let auto = selfupdate::auto_enabled();
    let wanted = util::read(cfg.host.state_dir.join(selfupdate::WANTED_FILE)).map(|s| s.trim().to_string());
    let last = selfupdate::read_status(&cfg.host.state_dir);
    let detail = match (&wanted, &last) {
        (Some(w), _) => format!("server asks for {w}"),
        (None, Some(s)) if s.ok => format!("last: {} → {} at {}", s.from, s.to, s.at),
        (None, Some(s)) => format!("last attempt {} → {} FAILED at {}: {}", s.from, s.to, s.at, s.error.as_deref().unwrap_or("?")),
        (None, None) => "no update requested".into(),
    };
    let failed = last.as_ref().is_some_and(|s| !s.ok) && wanted.is_none();
    let state = if auto { "on" } else { "off (sudo secpipe setup auto-update)" };
    if failed {
        line(false, "auto-update", format!("{state} — {detail}"));
    } else {
        println!("[{}] auto-update: {state} — {detail}", if auto { " ok " } else { " -- " });
    }
    for t in ["secpipe-daily.timer", "secpipe-weekly.timer"] {
        let active = util::run("systemctl", &["is-active", t], std::time::Duration::from_secs(10)).is_some_and(|r| r.stdout.trim() == "active");
        line(active, t, if active { "active".into() } else { "not active".into() });
    }
    if !ok {
        anyhow::bail!("doctor found problems");
    }
    Ok(())
}
