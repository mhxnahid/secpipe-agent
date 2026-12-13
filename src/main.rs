mod checks;
mod config;
mod configure;
mod model;
mod procfs;
mod report;
mod setup;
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
    /// Send one test event to Sentry (and a test object to S3 if enabled)
    Test,
    /// Validate config and connectivity
    Doctor,
    /// Print the effective configuration (secrets masked)
    Config,
    /// Interactive setup: Sentry, S3, heartbeat, checks and their options, security updates
    Configure,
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
        Cmd::Configure => configure::run(&cli.config),
        cmd => {
            let cfg = Config::load(&cli.config)?;
            match cmd {
                Cmd::Config => {
                    print!("{}", toml::to_string_pretty(&cfg.redacted())?);
                    Ok(())
                }
                Cmd::Run { schedule, dry_run, json } => run(&cfg, schedule, dry_run, json),
                Cmd::Check { name, json } => {
                    let c = checks::by_name(&name).with_context(|| format!("unknown check '{name}' (see `secpipe checks`)"))?;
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
                Cmd::Checks { .. } | Cmd::Setup { .. } | Cmd::Configure => unreachable!(),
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
    let dsn = cfg.sentry.dsn.as_ref().context("sentry.dsn is not set")?;
    let s = report::sentry::Sentry { dsn: report::sentry::Dsn::parse(dsn)?, agent: &agent };
    let f = model::Finding {
        check: "test".into(),
        key: "test".into(),
        severity: Severity::Info,
        title: "secpipe test event".into(),
        details: format!("Delivery test from {} ({}, {}).", report.host, report.os, report.arch),
    };
    println!("sentry: http {}", s.send(&report, &f)?);
    if cfg.s3.enabled {
        let s3 = report::s3::S3::new(cfg, &agent)?;
        let key = s3.upload_report(&report.host, "test", &serde_json::to_vec_pretty(&report)?)?;
        println!("s3: uploaded {key}");
    }
    Ok(())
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
    match &cfg.sentry.dsn {
        None => line(false, "sentry", "sentry.dsn not set".into()),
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
    if cfg.s3.enabled {
        match report::s3::S3::new(cfg, &agent).and_then(|s| s.check(&cfg.host_name())) {
            Ok(key) => line(true, "s3", format!("{} wrote {}/{key}", cfg.s3.endpoint, cfg.s3.bucket)),
            Err(e) => line(false, "s3", format!("{e:#}")),
        }
    } else {
        println!("[ -- ] s3: disabled");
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
