use anyhow::{Context, Result, bail};
use semver::Version;
use std::path::Path;
use std::process::{Command, Stdio};

/// Lenient version parse: "v1.2", "1.2.3.4", "1.0-beta" all become semver.
pub fn parse_ver(s: &str) -> Option<Version> {
    let s = s.trim().trim_start_matches(['v', 'V', '=']);
    if let Ok(v) = Version::parse(s) {
        return Some(v);
    }
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut parts: Vec<&str> = core.split('.').collect();
    if parts.len() > 4 || !parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    parts.truncate(3);
    while parts.len() < 3 {
        parts.push("0");
    }
    let base = parts.join(".");
    pre.and_then(|p| Version::parse(&format!("{base}-{p}")).ok()).or_else(|| Version::parse(&base).ok())
}

pub fn ver_gt(a: &str, b: &str) -> bool {
    matches!((parse_ver(a), parse_ver(b)), (Some(a), Some(b)) if a > b)
}

pub fn same_major(a: &str, b: &str) -> bool {
    matches!((parse_ver(a), parse_ver(b)), (Some(a), Some(b)) if a.major == b.major && (a.major != 0 || a.minor == b.minor))
}

pub fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).to_string_lossy().into_owned()
}

/// Run a command, failing with its stderr if it exits non-zero.
pub fn run(dir: &Path, cmd: &str, args: &[&str]) -> Result<String> {
    let out =
        Command::new(cmd).args(args).current_dir(dir).stdin(Stdio::null()).output().with_context(|| format!("could not run {cmd}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = err.trim().lines().rev().take(15).collect();
        let shown: String = args.join(" ").chars().take(80).collect(); // args may hold a whole PR body
        bail!("{cmd} {shown} failed: {}", tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn has_cmd(cmd: &str) -> bool {
    Command::new(cmd).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

/// Remove temp folders (`cvescan-*-<pid>`) left by runs that were killed before cleaning up,
/// e.g. with Ctrl-C. Only folders whose process is gone are touched.
pub fn remove_stale_temp() {
    // shortcut: liveness is checked through /proc, so this does nothing on macOS; add `kill -0` there if needed.
    if !Path::new("/proc").is_dir() {
        return;
    }
    let me = std::process::id().to_string();
    for e in std::fs::read_dir(std::env::temp_dir()).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(pid) = name.strip_prefix("cvescan-").and_then(|n| n.rsplit('-').next()) else { continue };
        if pid.bytes().all(|b| b.is_ascii_digit()) && pid != me && !Path::new("/proc").join(pid).exists() {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

pub fn today() -> chrono::NaiveDate {
    chrono::Local::now().date_naive()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        assert!(ver_gt("4.17.21", "4.17.15"));
        assert!(ver_gt("v1.10", "1.9.9"));
        assert!(!ver_gt("1.0.0-beta", "1.0.0"));
        assert!(same_major("4.1.0", "4.17.21"));
        assert!(!same_major("0.3.1", "0.4.0"));
        assert_eq!(parse_ver("1.2.3.4").unwrap().to_string(), "1.2.3");
        assert!(parse_ver("dev-main").is_none());
    }

    #[test]
    fn stale_temp_removed_live_kept() {
        let tmp = std::env::temp_dir();
        let dead = tmp.join("cvescan-test-4294967294"); // no such pid
        let live = tmp.join(format!("cvescan-test-{}", std::process::id()));
        std::fs::create_dir_all(&dead).unwrap();
        std::fs::create_dir_all(&live).unwrap();
        remove_stale_temp();
        assert!(!dead.exists() && live.exists());
        std::fs::remove_dir_all(live).unwrap();
    }
}
