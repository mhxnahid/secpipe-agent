use super::Ctx;
use crate::model::{Outcome, Severity::*};
use std::collections::HashMap;
use std::time::Duration;

/// Effective sshd settings (`sshd -T`), keys lowercase.
pub fn sshd_effective() -> Option<HashMap<String, String>> {
    let r = crate::util::run("sshd", &["-T"], Duration::from_secs(15))?;
    if !r.ok() {
        return None;
    }
    Some(
        r.stdout
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_ascii_lowercase()))
            .collect(),
    )
}

pub fn run(ctx: &Ctx) -> anyhow::Result<Outcome> {
    let cfg = &ctx.cfg.checks.ssh;
    if crate::util::which("sshd").is_none() {
        return Ok(Outcome::skip("sshd not installed"));
    }
    let Some(s) = sshd_effective() else {
        return Ok(Outcome::skip("`sshd -T` failed (needs root)"));
    };
    let mut o = Outcome::default();
    let get = |k: &str| s.get(k).cloned().unwrap_or_default();
    let root = get("permitrootlogin");
    let pw = get("passwordauthentication") == "yes";
    let kbd = get("kbdinteractiveauthentication") == "yes";
    o.set("permitrootlogin", &root);
    o.set("passwordauthentication", pw);
    o.set("kbdinteractiveauthentication", kbd);
    o.set("port", get("port"));

    let root_bad = !cfg.allowed_root_login.iter().any(|a| a == &root);
    let pw_bad = (pw || kbd) && !cfg.allow_password_auth;
    if root_bad && root == "yes" && (pw || kbd) {
        o.add(
            "root-password",
            Error,
            "Root can log in over SSH with a password",
            "PermitRootLogin yes + password authentication. Fix: set `PermitRootLogin prohibit-password` and \
             `PasswordAuthentication no` in /etc/ssh/sshd_config.d/, after confirming key access.",
        );
    } else {
        if root_bad {
            o.add("root-login", Warning, format!("SSH PermitRootLogin is '{root}'"), "Use 'prohibit-password' or 'no'.");
        }
        if pw_bad {
            o.add(
                "password-auth",
                Warning,
                "SSH password authentication is enabled",
                "Set `PasswordAuthentication no` (and KbdInteractiveAuthentication no) once all users have keys.",
            );
        }
    }
    Ok(o)
}
