use super::Ctx;
use crate::model::{Outcome, Severity::*};
use crate::procfs::{self, Proc};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

/// Benign deleted/fileless exes (e.g. runc re-exec via memfd).
const BENIGN_MEMFD: &[&str] = &["/memfd:runc_cloned", "/memfd:crun", "/memfd: (deleted)"];

pub fn run(ctx: &Ctx) -> anyhow::Result<Outcome> {
    let cfg = &ctx.cfg.checks.processes;
    if !crate::util::is_root() {
        return Ok(Outcome::skip("needs root to inspect other users' processes"));
    }
    let mut o = Outcome::default();
    let me = std::process::id();
    let pids: Vec<u32> = procfs::pids().into_iter().filter(|p| *p != me).collect();
    let t0 = Instant::now();
    let procs: HashMap<u32, Proc> = pids.iter().filter_map(|p| procfs::read_proc(*p)).map(|p| (p.pid, p)).collect();
    let allowed = |exe: &str| {
        cfg.allow_exe.iter().any(|a| match a.strip_suffix('*') {
            Some(prefix) => exe.starts_with(prefix),
            None => exe == a,
        })
    };

    let mut restart_needed: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for p in procs.values() {
        let Some(exe) = p.exe.as_deref() else { continue }; // kernel threads
        if allowed(exe) {
            continue;
        }
        let who = format!("{} (pid {}){}", p.comm, p.pid, if p.in_container { " [container]" } else { "" });

        // 1. Deleted / fileless binaries
        if let Some(path) = exe.strip_suffix(" (deleted)") {
            if path.starts_with("/memfd:") {
                if !BENIGN_MEMFD.iter().any(|b| exe.starts_with(b)) {
                    o.add(format!("memfd:{}", p.comm), Error, format!("Fileless process {who} runs from memory"), format!("exe: {exe}\ncmd: {}", p.cmdline));
                }
            } else if Path::new(&format!("/proc/{}/root{path}", p.pid)).exists() {
                // binary was replaced on disk (package update): needs restart
                restart_needed.entry(path.to_string()).or_default().push(p.pid);
            } else {
                o.add(format!("deleted:{path}"), Error, format!("{who} runs from a deleted binary {path}"), format!("cmd: {}", p.cmdline));
            }
        }

        let clean = exe.trim_end_matches(" (deleted)");
        // 2. Executables in world-writable temp dirs
        if cfg.suspicious_dirs.iter().any(|d| clean.starts_with(&format!("{}/", d.trim_end_matches('/')))) {
            o.add(format!("tmp-exe:{clean}"), Error, format!("{who} runs from temp dir: {clean}"), format!("cmd: {}", p.cmdline));
        }

        // 3. Miner indicators in name / exe / cmdline
        let hay = format!("{} {} {}", p.comm, clean, p.cmdline).to_ascii_lowercase();
        if let Some(m) = cfg.miner_names.iter().find(|m| hay.contains(m.as_str())) {
            o.add(format!("miner:{}", p.comm), Fatal, format!("Possible cryptominer: {who} matches '{m}'"), format!("exe: {exe}\ncmd: {}", p.cmdline));
        }
    }
    if !restart_needed.is_empty() {
        let list = restart_needed.iter().map(|(k, v)| format!("{k}  pids {v:?}")).collect::<Vec<_>>().join("\n");
        o.set("restart_needed", &restart_needed);
        o.add("restart-needed", Warning, format!("{} updated binaries still running old code", restart_needed.len()), format!("Restart these services to load security fixes:\n{list}"));
    }

    // 4. Connections to mining-pool ports (all network namespaces, incl. containers)
    let owners = procfs::socket_owners(&pids);
    let mut hits: BTreeMap<String, String> = BTreeMap::new();
    for rep in procfs::netns_representatives(&pids) {
        for s in procfs::tcp_sockets(&format!("/proc/{rep}")) {
            if s.state == 0x01 && cfg.pool_ports.contains(&s.remote_port) && !s.remote.is_loopback() {
                let who = owners.get(&s.inode).and_then(|pid| procs.get(pid)).map(|p| format!("{} (pid {})", p.comm, p.pid)).unwrap_or("?".into());
                hits.insert(format!("{}:{}", s.remote, s.remote_port), who);
            }
        }
    }
    for (dst, who) in &hits {
        o.add(format!("pool-port:{dst}"), Error, format!("{who} connected to {dst} (mining-pool port)"), "Verify this connection is expected; add the port to processes.pool_ports overrides if it is.");
    }

    // 5. Busy binaries not owned by any package (host only; containers ship their own)
    let wait = Duration::from_secs(cfg.cpu_sample_secs).saturating_sub(t0.elapsed());
    std::thread::sleep(wait);
    let secs = t0.elapsed().as_secs_f64();
    let mut busy = vec![];
    for p in procs.values().filter(|p| !p.in_container && p.exe.is_some()) {
        let Some(now) = procfs::cpu_ticks(p.pid) else { continue };
        let pct = (now.saturating_sub(p.cpu_ticks) as f64 / procfs::CLK_TCK) / secs * 100.0;
        if pct >= cfg.cpu_warn_pct {
            let exe = p.exe.as_deref().unwrap_or("").trim_end_matches(" (deleted)");
            busy.push(serde_json::json!({"pid": p.pid, "comm": p.comm, "exe": exe, "cpu_pct": pct.round()}));
            if !allowed(exe) && !dpkg_owned(exe) {
                o.add(
                    format!("busy-unpackaged:{exe}"),
                    Warning,
                    format!("Unpackaged binary {} (pid {}) using {:.0}% CPU", p.comm, p.pid, pct),
                    format!("exe: {exe}\ncmd: {}\nIf legitimate, add to processes.allow_exe.", p.cmdline),
                );
            }
        }
    }
    o.set("busy_processes", busy);
    o.set("processes_scanned", procs.len());
    Ok(o)
}

fn dpkg_owned(exe: &str) -> bool {
    let mut candidates = vec![exe.to_string()];
    // usrmerge: dpkg may know /bin/x while the kernel reports /usr/bin/x
    if let Some(rest) = exe.strip_prefix("/usr") {
        candidates.push(rest.to_string());
    }
    candidates.iter().any(|c| crate::util::run("dpkg", &["-S", c], Duration::from_secs(20)).is_some_and(|r| r.ok()))
}
