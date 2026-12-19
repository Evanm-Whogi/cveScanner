//! Pre-push checks: only cvescan's own edits get staged, and nothing secret leaves the machine.
use crate::util;
use anyhow::{Result, bail};
use regex::Regex;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

const ALLOWED_NAMES: &[&str] =
    &["package-lock.json", "package.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "Cargo.toml", "composer.lock", "composer.json"];
const KNOWN_HOSTS: &[&str] = &["registry.npmjs.org", "registry.yarnpkg.com", "github.com", "index.crates.io"];

static BLOCKED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(^|/)(\.env[^/]*|[^/]*\.pem|[^/]*\.key|id_rsa[^/]*|id_ed25519[^/]*|[^/]*\.p12|[^/]*\.pfx|credentials[^/]*|\.npmrc|\.pypirc|auth\.json)$").unwrap()
});
const CREDENTIAL_URL: &str = r"[a-z][a-z0-9+.-]*://[^/\s:@'\x22]+:[^/\s@'\x22]+@";
static CREDENTIAL_URL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(CREDENTIAL_URL).unwrap());
static SECRETS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("AWS access key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("GitHub token", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}"),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("Stripe key", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
        ("Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
        ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        ("URL with password", CREDENTIAL_URL),
        ("npm auth token", r"_auth(Token)?\s*[=:]"),
    ]
    .into_iter()
    .map(|(n, r)| (n, Regex::new(r).unwrap()))
    .collect()
});
static HOST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:resolved|tarball|source)["']?\s*[:=]\s*["']?(?:registry\+|sparse\+)?https?://([^/"'\s]+)"#).unwrap());

pub fn is_allowed(path: &str, docker_files: &BTreeSet<String>) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    (ALLOWED_NAMES.contains(&name) || docker_files.contains(path)) && !BLOCKED.is_match(path)
}

/// Secrets in the added lines of a unified diff.
pub fn find_secrets(diff: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for line in diff.lines().filter(|l| l.starts_with('+') && !l.starts_with("+++")) {
        for (name, re) in SECRETS.iter() {
            if re.is_match(line) {
                hits.push(format!("{name}: {}", line.chars().take(60).collect::<String>()));
            }
        }
    }
    hits
}

/// Registry hosts that appear in added lines but nowhere in removed lines and aren't well-known.
pub fn new_hosts(diff: &str) -> BTreeSet<String> {
    let hosts = |sign: char| -> BTreeSet<String> {
        diff.lines()
            .filter(|l| l.starts_with(sign) && !l.starts_with("+++") && !l.starts_with("---"))
            .flat_map(|l| HOST.captures_iter(l).map(|c| c[1].to_string()).collect::<Vec<_>>())
            .collect()
    };
    let old = hosts('-');
    hosts('+').into_iter().filter(|h| !old.contains(h) && !KNOWN_HOSTS.contains(&h.as_str())).collect()
}

/// Stage exactly `changed` (paths relative to repo) and verify the staged diff. Err means: do not commit.
pub fn check(repo: &Path, changed: &[PathBuf], docker_files: &BTreeSet<String>, allow_large: bool) -> Result<()> {
    let changed: BTreeSet<String> = changed.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    for p in &changed {
        if !is_allowed(p, docker_files) {
            bail!("refusing to commit {p}: not a file cvescan is allowed to change");
        }
    }
    // Every modified tracked file must be one cvescan changed.
    let status = util::run(repo, "git", &["status", "--porcelain", "--untracked-files=no"])?;
    for line in status.lines() {
        let path = line.get(3..).unwrap_or("").trim_matches('"');
        if !changed.contains(path) {
            bail!("unexpected change to {path}; aborting");
        }
    }
    let mut add = vec!["add", "--"];
    add.extend(changed.iter().map(String::as_str));
    util::run(repo, "git", &add)?;

    let staged: BTreeSet<String> = util::run(repo, "git", &["diff", "--cached", "--name-only"])?.lines().map(String::from).collect();
    if let Some(p) = staged.iter().find(|p| !changed.contains(*p) || !is_allowed(p, docker_files)) {
        bail!("staged file {p} is not allowed");
    }
    let diff = util::run(repo, "git", &["diff", "--cached", "-U0"])?;

    if util::has_cmd("gitleaks") {
        let out = Command::new("gitleaks").args(["git", "--staged", "--no-banner", "--redact", "."]).current_dir(repo).output()?;
        match out.status.code() {
            Some(0) => {}
            Some(1) => bail!("gitleaks found secrets in the staged diff:\n{}", String::from_utf8_lossy(&out.stdout).trim()),
            _ => bail!("gitleaks failed: {}", String::from_utf8_lossy(&out.stderr).trim()),
        }
    } else {
        let hits = find_secrets(&diff);
        if !hits.is_empty() {
            bail!("possible secrets in the staged diff:\n  {}", hits.join("\n  "));
        }
    }
    let hosts = new_hosts(&diff);
    if !hosts.is_empty() {
        bail!("lockfile now resolves packages from new host(s): {}", hosts.into_iter().collect::<Vec<_>>().join(", "));
    }
    if diff.lines().any(|l| l.starts_with('+') && CREDENTIAL_URL_RE.is_match(l)) {
        bail!("a lockfile line now contains a URL with credentials");
    }
    let numstat = util::run(repo, "git", &["diff", "--cached", "--numstat"])?;
    let rewritten = rewritten_lockfiles(&numstat, |p| std::fs::read_to_string(repo.join(p)).map(|t| t.lines().count()).unwrap_or(0));
    if !rewritten.is_empty() && !allow_large {
        bail!(
            "most of {} changed, which looks like a full lockfile rewrite rather than targeted fixes. Review it with --dry-run, then re-run with --allow-large-diff",
            rewritten.join(", ")
        );
    }
    Ok(())
}

const LOCKFILES: &[&str] = &["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "composer.lock"];

/// Lockfiles (of real size) where more than half the lines changed. Targeted fixes touch a few
/// percent of a lockfile even when one bump drags in many sub-dependencies; a rewrite (new
/// package manager version, regenerated from scratch) touches nearly all of it.
pub fn rewritten_lockfiles(numstat: &str, lines_now: impl Fn(&str) -> usize) -> Vec<String> {
    numstat
        .lines()
        .filter_map(|l| {
            let mut w = l.split('\t');
            let (add, del, path) = (w.next()?.parse::<usize>().ok()?, w.next()?.parse::<usize>().ok()?, w.next()?);
            let name = path.rsplit('/').next().unwrap_or(path);
            let total = lines_now(path).max(del);
            (LOCKFILES.contains(&name) && total >= 200 && add.max(del) * 2 > total).then(|| path.to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn lockfile_rewrite_detection() {
        let lines = |p: &str| if p.ends_with("package.json") { 80 } else { 10_000 };
        // a real fix: ~600 lines changed in a 10k-line lockfile, plus overrides
        let ok = "580\t560\tserver/package-lock.json\n20\t1\tserver/package.json\n12\t9\tclient/package-lock.json\n";
        assert!(rewritten_lockfiles(ok, lines).is_empty());
        let bad = "9800\t9900\tpnpm-lock.yaml\n";
        assert_eq!(rewritten_lockfiles(bad, lines), vec!["pnpm-lock.yaml"]);
        // small lockfiles are not judged; binary files ("-") are skipped
        assert!(rewritten_lockfiles("50\t40\tCargo.lock\n-\t-\tlogo.png\n", |_| 90).is_empty());
    }

    use super::*;

    #[test]
    fn allow_and_block_lists() {
        let dockers: BTreeSet<String> = ["docker/Dockerfile".to_string()].into();
        assert!(is_allowed("apps/web/package.json", &dockers));
        assert!(is_allowed("docker/Dockerfile", &dockers));
        assert!(!is_allowed("Dockerfile", &dockers));
        assert!(!is_allowed(".env", &dockers));
        assert!(!is_allowed("src/main.rs", &dockers));
        assert!(BLOCKED.is_match("config/.env.production") && BLOCKED.is_match("certs/server.pem") && BLOCKED.is_match(".npmrc"));
    }

    #[test]
    fn planted_secrets_are_found() {
        let diff = "+++ b/package.json\n+  \"x\": \"AKIAIOSFODNN7EXAMPLE\",\n+ghp_abcdefghijklmnopqrstuvwxyz0123456789\n\
                    +-----BEGIN OPENSSH PRIVATE KEY-----\n+\"resolved\": \"https://user:hunter2@npm.corp.example/x.tgz\"\n\
                    -  \"AKIAIOSFODNN7EXAMPLF\"\n+ \"integrity\": \"sha512-abcAKIAdef==\"\n";
        let hits = find_secrets(diff);
        assert_eq!(hits.len(), 4, "{hits:?}");
    }

    #[test]
    fn new_registry_hosts() {
        let diff = "-    \"resolved\": \"https://registry.npmjs.org/a/-/a-1.tgz\",\n\
                    +    \"resolved\": \"https://registry.npmjs.org/a/-/a-2.tgz\",\n\
                    +    \"resolved\": \"https://evil.example.com/b/-/b-2.tgz\",\n\
                    +source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(new_hosts(diff), ["evil.example.com".to_string()].into());
    }

    /// Real git + gitleaks against a staged planted secret, without making any commit.
    #[test]
    fn check_blocks_staged_secret() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        util::run(r, "git", &["init", "-q"]).unwrap();
        std::fs::write(r.join("package.json"), "{\"token\": \"ghp_R8x2kQ9vLmN4pT7wYz1aB3cD5eF6gH0jK2lM\"}\n").unwrap();
        let err = check(r, &["package.json".into()], &BTreeSet::new(), false).unwrap_err().to_string();
        assert!(err.contains("secret"), "{err}");
        // A clean file passes.
        let d2 = tempfile::tempdir().unwrap();
        util::run(d2.path(), "git", &["init", "-q"]).unwrap();
        std::fs::write(d2.path().join("package.json"), "{\"name\": \"ok\"}\n").unwrap();
        check(d2.path(), &["package.json".into()], &BTreeSet::new(), false).unwrap();
        assert!(check(d2.path(), &[".env".into()], &BTreeSet::new(), false).is_err());
    }
}
