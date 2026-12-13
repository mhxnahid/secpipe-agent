//! Minimal /proc readers (no external crate, low memory).
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub const CLK_TCK: f64 = 100.0; // USER_HZ on Linux x86_64/arm64

#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
    /// readlink(/proc/pid/exe), may end with " (deleted)"
    pub exe: Option<String>,
    pub cpu_ticks: u64,
    pub in_container: bool,
}

pub fn pids() -> Vec<u32> {
    std::fs::read_dir("/proc")
        .map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default()
}

pub fn read_proc(pid: u32) -> Option<Proc> {
    let base = format!("/proc/{pid}");
    let stat = std::fs::read_to_string(format!("{base}/stat")).ok()?;
    let (comm, rest) = {
        let l = stat.find('(')?;
        let r = stat.rfind(')')?;
        (stat[l + 1..r].to_string(), &stat[r + 1..])
    };
    let f: Vec<&str> = rest.split_whitespace().collect();
    let cpu_ticks = f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?;
    let cmdline = std::fs::read(format!("{base}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
        .unwrap_or_default();
    let exe = std::fs::read_link(format!("{base}/exe")).ok().map(|p| p.to_string_lossy().into_owned());
    let cg = std::fs::read_to_string(format!("{base}/cgroup")).unwrap_or_default();
    let in_container = ["docker", "containerd", "kubepods", "libpod", "lxc.payload"].iter().any(|k| cg.contains(k));
    Some(Proc { pid, comm, cmdline, exe, cpu_ticks, in_container })
}

pub fn cpu_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

/// socket inode -> pid, across all processes.
pub fn socket_owners(pids: &[u32]) -> HashMap<u64, u32> {
    let mut m = HashMap::new();
    for &pid in pids {
        let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for e in rd.flatten() {
            if let Ok(t) = std::fs::read_link(e.path()) {
                let t = t.to_string_lossy();
                if let Some(ino) = t.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    if let Ok(ino) = ino.parse() {
                        m.entry(ino).or_insert(pid);
                    }
                }
            }
        }
    }
    m
}

#[derive(Debug, Clone)]
pub struct TcpSock {
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub state: u8, // 0x01 established, 0x0A listen
    pub inode: u64,
}

/// Parse /proc/<base>/net/tcp and tcp6. `base` = "/proc" or "/proc/<pid>".
pub fn tcp_sockets(base: &str) -> Vec<TcpSock> {
    let mut out = vec![];
    for (file, v6) in [("net/tcp", false), ("net/tcp6", true)] {
        let Ok(s) = std::fs::read_to_string(Path::new(base).join(file)) else { continue };
        for line in s.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let (Some((la, lp)), Some((ra, rp))) = (parse_addr(f[1], v6), parse_addr(f[2], v6)) else { continue };
            let (Ok(state), Ok(inode)) = (u8::from_str_radix(f[3], 16), f[9].parse()) else { continue };
            out.push(TcpSock { local: la, local_port: lp, remote: ra, remote_port: rp, state, inode });
        }
    }
    out
}

fn parse_addr(s: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let ip = if !v6 {
        IpAddr::V4(Ipv4Addr::from(u32::from_str_radix(a, 16).ok()?.to_le_bytes()))
    } else {
        if a.len() != 32 {
            return None;
        }
        let mut b = [0u8; 16];
        for i in 0..4 {
            let w = u32::from_str_radix(&a[i * 8..i * 8 + 8], 16).ok()?.to_le_bytes();
            b[i * 4..i * 4 + 4].copy_from_slice(&w);
        }
        let v6 = Ipv6Addr::from(b);
        match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        }
    };
    Some((ip, port))
}

/// One representative pid per network namespace (to read container sockets).
pub fn netns_representatives(pids: &[u32]) -> Vec<u32> {
    let mut seen = HashMap::new();
    for &pid in pids {
        if let Ok(ns) = std::fs::read_link(format!("/proc/{pid}/ns/net")) {
            seen.entry(ns).or_insert(pid);
        }
    }
    seen.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addr_parsing() {
        assert_eq!(parse_addr("0100007F:0016", false), Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 22)));
        assert_eq!(parse_addr("00000000000000000000000000000000:01BB", true), Some((IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443)));
        assert_eq!(
            parse_addr("0000000000000000FFFF00000100007F:0050", true),
            Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 80))
        );
    }
}
