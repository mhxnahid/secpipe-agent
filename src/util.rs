use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

pub struct CmdOut {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}
impl CmdOut {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

/// Run a command with a hard timeout. Returns None if it can't be started.
pub fn run(cmd: &str, args: &[&str], timeout: Duration) -> Option<CmdOut> {
    let bin = which(cmd)?;
    let mut child = Command::new(bin)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut so = child.stdout.take()?;
    let mut se = child.stderr.take()?;
    let t1 = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = so.read_to_string(&mut s);
        s
    });
    let t2 = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = se.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => break None,
        }
    };
    Some(CmdOut { code, stdout: t1.join().unwrap_or_default(), stderr: t2.join().unwrap_or_default() })
}

/// Feeds `input` to a command's stdin and waits up to `timeout` for it to exit 0. Its output
/// is discarded, not captured: clipboard tools (xclip, wl-copy) fork a child that keeps
/// stdout open, which `run` would wait on forever.
pub fn pipe_to(cmd: &str, args: &[&str], input: &[u8], timeout: Duration) -> bool {
    use std::io::Write;
    let Some(bin) = which(cmd) else { return false };
    let Ok(mut child) = Command::new(bin).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => return false,
        }
    }
}

pub fn which(cmd: &str) -> Option<PathBuf> {
    if cmd.contains('/') {
        return Path::new(cmd).exists().then(|| PathBuf::from(cmd));
    }
    let path = std::env::var("PATH").unwrap_or_default();
    path.split(':')
        .chain(["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"])
        .map(|d| Path::new(d).join(cmd))
        .find(|p| p.is_file())
}

pub fn age_days(p: &Path) -> Option<u64> {
    let m = std::fs::metadata(p).ok()?.modified().ok()?;
    Some(SystemTime::now().duration_since(m).unwrap_or_default().as_secs() / 86_400)
}

pub fn read(p: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

pub fn hostname() -> String {
    read("/proc/sys/kernel/hostname")
        .or_else(|| run("hostname", &[], Duration::from_secs(5)).map(|o| o.stdout))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

pub fn kernel_release() -> String {
    read("/proc/sys/kernel/osrelease")
        .or_else(|| run("uname", &["-r"], Duration::from_secs(5)).map(|o| o.stdout))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// (ID, VERSION_ID, PRETTY_NAME) from /etc/os-release; on macOS from `sw_vers`.
pub fn os_release() -> (String, String, String) {
    let Some(s) = read("/etc/os-release") else {
        if cfg!(target_os = "macos") {
            let ver = run("sw_vers", &["-productVersion"], Duration::from_secs(5)).map(|o| o.stdout.trim().to_string()).unwrap_or_default();
            return ("macos".into(), ver.clone(), format!("macOS {ver}"));
        }
        return Default::default();
    };
    let get = |k: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim_matches('"').to_string())
            .unwrap_or_default()
    };
    (get("ID"), get("VERSION_ID"), get("PRETTY_NAME"))
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// Natural ("version") ordering: digit runs compare numerically.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn chunks(s: &str) -> Vec<(bool, String)> {
        let mut out: Vec<(bool, String)> = vec![];
        for c in s.chars() {
            let d = c.is_ascii_digit();
            match out.last_mut() {
                Some((ld, buf)) if *ld == d => buf.push(c),
                _ => out.push((d, c.to_string())),
            }
        }
        out
    }
    let (ca, cb) = (chunks(a), chunks(b));
    for (x, y) in ca.iter().zip(cb.iter()) {
        let o = if x.0 && y.0 {
            let (nx, ny) = (x.1.trim_start_matches('0'), y.1.trim_start_matches('0'));
            nx.len().cmp(&ny.len()).then_with(|| nx.cmp(ny))
        } else {
            x.1.cmp(&y.1)
        };
        if o != std::cmp::Ordering::Equal {
            return o;
        }
    }
    ca.len().cmp(&cb.len())
}

/// Keep text payloads bounded.
pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n… (truncated)", &s[..end])
}

pub fn is_root() -> bool {
    nix::unistd::geteuid().is_root()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_sort() {
        assert_eq!(version_cmp("6.12.121+deb13-amd64", "6.12.73+deb13-amd64"), std::cmp::Ordering::Greater);
        assert_eq!(version_cmp("6.8.0-155-generic", "6.8.0-51-generic"), std::cmp::Ordering::Greater);
    }
}
