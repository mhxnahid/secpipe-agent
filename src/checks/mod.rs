pub mod apps;
pub mod disk;
pub mod network;
pub mod processes;
pub mod ssh;
pub mod updates;

use crate::config::{Config, Profile};
use crate::model::Outcome;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Schedule {
    Daily,
    Weekly,
}
impl Schedule {
    pub fn as_str(&self) -> &'static str {
        match self {
            Schedule::Daily => "daily",
            Schedule::Weekly => "weekly",
        }
    }
}

pub struct Ctx<'a> {
    pub cfg: &'a Config,
    #[allow(dead_code)] // used by weekly-only scanners (phase 3)
    pub schedule: Schedule,
}

pub struct Check {
    pub name: &'static str,
    pub about: &'static str,
    pub run: fn(&Ctx) -> anyhow::Result<Outcome>,
    /// The check's `enabled` switch in the config (read by runs, toggled by `secpipe configure`).
    pub enabled: fn(&mut Config) -> &mut bool,
    /// Only on the weekly schedule.
    pub weekly_only: bool,
    /// Only with profile = "full".
    pub full_only: bool,
}

pub const ALL: &[Check] = &[
    Check {
        name: "updates",
        about: "security updates applied, unattended-upgrades healthy, reboot/kernel pending",
        run: updates::run,
        enabled: |c| &mut c.checks.updates.enabled,
        weekly_only: false,
        full_only: false,
    },
    Check {
        name: "ssh",
        about: "sshd root login and password authentication",
        run: ssh::run,
        enabled: |c| &mut c.checks.ssh.enabled,
        weekly_only: false,
        full_only: false,
    },
    Check {
        name: "network",
        about: "host firewall, Docker ports bypassing ufw, fail2ban, exposed listeners",
        run: network::run,
        enabled: |c| &mut c.checks.network.enabled,
        weekly_only: false,
        full_only: false,
    },
    Check {
        name: "disk",
        about: "filesystem space and inode usage",
        run: disk::run,
        enabled: |c| &mut c.checks.disk.enabled,
        weekly_only: false,
        full_only: false,
    },
    Check {
        name: "processes",
        about: "deleted/fileless binaries, executables in tmp dirs, miners, pool connections, busy unpackaged binaries",
        run: processes::run,
        enabled: |c| &mut c.checks.processes.enabled,
        weekly_only: false,
        full_only: false,
    },
    Check {
        name: "apps",
        about: "app projects: package inventory for vulnerability matching, Laravel debug mode, exposed .env",
        run: apps::run,
        enabled: |c| &mut c.checks.apps.enabled,
        weekly_only: false,
        full_only: false,
    },
];

pub fn selected(cfg: &Config, schedule: Schedule) -> Vec<&'static Check> {
    let mut scratch = cfg.clone(); // `enabled` hands out the switch mutably; read it from a copy
    ALL.iter()
        .filter(|c| *(c.enabled)(&mut scratch))
        .filter(|c| !c.weekly_only || schedule == Schedule::Weekly)
        .filter(|c| !c.full_only || cfg.host.profile == Profile::Full)
        .collect()
}

pub fn by_name(name: &str) -> Option<&'static Check> {
    ALL.iter().find(|c| c.name == name)
}
