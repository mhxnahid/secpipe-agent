use super::Ctx;
use crate::model::{Outcome, Severity::*};
use serde::Serialize;
use std::collections::HashSet;

const PSEUDO_FS: &[&str] = &[
    "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "overlay", "squashfs", "nsfs", "tracefs",
    "debugfs", "securityfs", "pstore", "bpf", "autofs", "mqueue", "hugetlbfs", "fusectl", "configfs", "ramfs",
    "rpc_pipefs", "binfmt_misc", "efivarfs", "fuse.lxcfs", "nfsd", "fuse.gvfsd-fuse", "fuse.portal", "iso9660",
];

#[derive(Serialize)]
struct Fs {
    mount: String,
    fstype: String,
    used_pct: u8,
    inode_used_pct: Option<u8>,
    size_gb: f64,
}

pub fn run(ctx: &Ctx) -> anyhow::Result<Outcome> {
    let cfg = &ctx.cfg.checks.disk;
    let mut o = Outcome::default();
    let mounts = crate::util::read("/proc/mounts").unwrap_or_default();
    let mut seen_dev = HashSet::new();
    let mut out = vec![];
    for l in mounts.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let (dev, mnt, fstype) = (f[0], f[1].replace("\\040", " "), f[2]);
        if PSEUDO_FS.contains(&fstype)
            || ["/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/containers"]
                .iter()
                .any(|p| mnt == *p || mnt.starts_with(&format!("{p}/")))
            || cfg.ignore_mounts.iter().any(|m| m == &mnt)
            || !seen_dev.insert(dev.to_string())
        {
            continue;
        }
        let Ok(st) = nix::sys::statvfs::statvfs(mnt.as_str()) else { continue };
        let frs = st.fragment_size() as f64;
        let (blocks, bfree, bavail) = (st.blocks() as f64, st.blocks_free() as f64, st.blocks_available() as f64);
        if blocks == 0.0 {
            continue;
        }
        let used = blocks - bfree;
        let pct = ((used / (used + bavail)) * 100.0).ceil().min(100.0) as u8;
        let ipct = (st.files() > 0).then(|| {
            let (files, ffree) = (st.files() as f64, st.files_free() as f64);
            (((files - ffree) / files) * 100.0).ceil().min(100.0) as u8
        });
        if pct >= cfg.warn_pct {
            o.add(format!("space:{mnt}"), Warning, format!("Disk {mnt} is {pct}% full"), format!("{dev} ({fstype}), {:.1} GB total", blocks * frs / 1e9));
        }
        if let Some(ip) = ipct.filter(|ip| *ip >= cfg.inode_warn_pct) {
            o.add(format!("inodes:{mnt}"), Warning, format!("Disk {mnt} inodes {ip}% used"), format!("{dev} ({fstype})"));
        }
        out.push(Fs { mount: mnt, fstype: fstype.into(), used_pct: pct, inode_used_pct: ipct, size_gb: (blocks * frs / 1e9 * 10.0).round() / 10.0 });
    }
    o.set("filesystems", out);
    Ok(o)
}
