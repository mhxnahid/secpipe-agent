use super::Ctx;
use crate::model::{Outcome, Severity::*};
use crate::procfs;
use crate::util::run as sh;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

#[derive(Serialize, Clone)]
struct Listener {
    port: u16,
    addr: String,
    process: String,
}

pub fn run(ctx: &Ctx) -> anyhow::Result<Outcome> {
    let cfg = &ctx.cfg.checks.network;
    let mut o = Outcome::default();

    // --- exposed TCP listeners in the host network namespace
    let pids = procfs::pids();
    let owners = procfs::socket_owners(&pids);
    let mut exposed: BTreeMap<u16, Listener> = BTreeMap::new();
    for s in procfs::tcp_sockets("/proc").into_iter().filter(|s| s.state == 0x0A && !s.local.is_loopback()) {
        let process = owners
            .get(&s.inode)
            .and_then(|pid| procfs::read_proc(*pid))
            .map(|p| p.comm)
            .unwrap_or_else(|| "?".into());
        exposed.entry(s.local_port).or_insert(Listener { port: s.local_port, addr: s.local.to_string(), process });
    }
    o.set("exposed_listeners", exposed.values().collect::<Vec<_>>());

    // --- does this host have a public IPv4 on an interface?
    let public_ips = public_ipv4s();
    o.set("public_ipv4", &public_ips);

    // --- firewall state
    let ufw = ufw_status();
    let fw = if let Some((true, _)) = &ufw {
        "ufw"
    } else if nft_input_drop() {
        "nftables"
    } else if iptables_input_drop() {
        "iptables"
    } else {
        "none"
    };
    o.set("firewall", fw);

    let reportable: Vec<&Listener> = exposed.values().filter(|l| !cfg.ignore_ports.contains(&l.port)).collect();
    if fw == "none" && cfg.require_firewall && !reportable.is_empty() {
        let list = reportable.iter().map(|l| format!("{}/tcp  {}  ({})", l.port, l.addr, l.process)).collect::<Vec<_>>().join("\n");
        o.add("no-firewall", Warning, "No host firewall active", format!("Ports reachable on all interfaces:\n{list}"));
    }

    // --- Docker publishes ports straight through iptables/nft, bypassing ufw
    if cfg.docker_bypass {
        if let Some((true, allowed)) = &ufw {
            let leaks: Vec<&&Listener> =
                reportable.iter().filter(|l| l.process == "docker-proxy" && !allowed.contains(&l.port)).collect();
            if !leaks.is_empty() {
                let ports = leaks.iter().map(|l| l.port.to_string()).collect::<Vec<_>>().join(", ");
                // Internet-facing hosts: error. LAN-only hosts: warning (often intended for a reverse proxy).
                let sev = if public_ips.is_empty() { Warning } else { Error };
                o.add(
                    format!("docker-bypass:{ports}"),
                    sev,
                    format!("Docker exposes port(s) {ports} to the network, bypassing ufw"),
                    format!(
                        "ufw does not allow {ports}, but Docker-published ports skip ufw rules.\n\
                         Fix: publish as 127.0.0.1:<port>:<port>, or remove the ports: mapping.\n{}",
                        leaks.iter().map(|l| format!("{}/tcp on {}", l.port, l.addr)).collect::<Vec<_>>().join("\n")
                    ),
                );
            }
        }
    }

    // --- fail2ban when SSH accepts passwords from the network
    // sshd may be socket-activated (Ubuntu 24.04: listener owned by systemd), so match by port
    let sshd = super::ssh::sshd_effective();
    let ssh_ports: Vec<u16> = sshd
        .as_ref()
        .and_then(|s| s.get("port"))
        .map(|p| p.split_whitespace().filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_else(|| vec![22]);
    if cfg.require_fail2ban && exposed.values().any(|l| l.process == "sshd" || ssh_ports.contains(&l.port)) {
        let pw = sshd.as_ref().is_some_and(|s| s.get("passwordauthentication").is_some_and(|v| v == "yes"));
        let f2b = sh("systemctl", &["is-active", "fail2ban"], Duration::from_secs(10)).is_some_and(|r| r.stdout.trim() == "active");
        o.set("fail2ban_active", f2b);
        if pw && !f2b {
            o.add("no-fail2ban", Warning, "SSH accepts passwords but fail2ban is not running", "Install/enable fail2ban or disable password auth.");
        }
    }
    Ok(o)
}

/// Some((active, allowed inbound ports)) if ufw is installed.
fn ufw_status() -> Option<(bool, BTreeSet<u16>)> {
    let r = sh("ufw", &["status"], Duration::from_secs(15))?;
    let active = r.stdout.lines().any(|l| l.trim() == "Status: active");
    let mut ports = BTreeSet::new();
    for l in r.stdout.lines() {
        if l.contains(" OUT") || !(l.contains("ALLOW") || l.contains("LIMIT")) {
            continue;
        }
        let target = l.split("  ").next().unwrap_or("").trim();
        let target = target.trim_end_matches(" (v6)");
        match target {
            "OpenSSH" => {
                ports.insert(22);
            }
            "Nginx Full" | "Apache Full" | "WWW Full" => {
                ports.extend([80, 443]);
            }
            "Nginx HTTP" | "Apache" | "WWW" => {
                ports.insert(80);
            }
            "Nginx HTTPS" | "Apache Secure" | "WWW Secure" => {
                ports.insert(443);
            }
            _ => {
                let spec = target.split('/').next().unwrap_or("");
                for part in spec.split(',') {
                    if let Some((a, b)) = part.split_once(':') {
                        if let (Ok(a), Ok(b)) = (a.parse::<u16>(), b.parse::<u16>()) {
                            ports.extend(a..=b);
                        }
                    } else if let Ok(p) = part.parse::<u16>() {
                        ports.insert(p);
                    }
                }
            }
        }
    }
    Some((active, ports))
}

/// Global-scope IPv4 addresses that are not private/CGNAT/link-local.
fn public_ipv4s() -> Vec<String> {
    let Some(r) = sh("ip", &["-o", "-4", "addr", "show", "scope", "global"], Duration::from_secs(10)) else { return vec![] };
    r.stdout
        .lines()
        .filter_map(|l| l.split_whitespace().skip_while(|t| *t != "inet").nth(1))
        .filter_map(|cidr| cidr.split('/').next()?.parse::<std::net::Ipv4Addr>().ok())
        .filter(|ip| {
            let o = ip.octets();
            !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1])))
        })
        .map(|ip| ip.to_string())
        .collect()
}

fn nft_input_drop() -> bool {
    sh("nft", &["list", "ruleset"], Duration::from_secs(15)).is_some_and(|r| {
        let mut in_input = false;
        r.stdout.lines().any(|l| {
            let l = l.trim();
            if l.starts_with("chain ") {
                in_input = false;
            }
            if l.contains("hook input") {
                in_input = true;
            }
            in_input && l.contains("hook input") && (l.contains("policy drop") || l.contains("policy reject"))
        })
    })
}

fn iptables_input_drop() -> bool {
    sh("iptables", &["-S", "INPUT"], Duration::from_secs(15))
        .is_some_and(|r| r.stdout.lines().next().is_some_and(|l| l.trim() == "-P INPUT DROP"))
}
