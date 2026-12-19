//! --pr: fix in a throwaway worktree, check, commit, push, open (or update) a PR.
use crate::cache::Cache;
use crate::model::*;
use crate::scan::{self, Opts};
use crate::{fix, sanity, util};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub struct PrArgs {
    pub dry_run: bool,
    pub test: bool,
    pub allow_large_diff: bool,
}

/// A detached checkout of origin/<branch> in a temp folder, removed however we leave.
/// Detached: no local branch to clean up, and the user's own checkout is never touched.
struct Worktree<'a> {
    repo: &'a Path,
    path: PathBuf,
}

impl<'a> Worktree<'a> {
    fn add(repo: &'a Path, branch: &str, label: &str) -> Result<Self> {
        // Forget worktrees whose folder is gone (left by an interrupted run).
        let _ = util::run(repo, "git", &["worktree", "prune"]);
        util::run(repo, "git", &["fetch", "-q", "origin", &format!("+refs/heads/{branch}:refs/remotes/origin/{branch}")])
            .with_context(|| format!("fetching origin/{branch}"))?;
        let wt = Worktree { repo, path: std::env::temp_dir().join(format!("cvescan-{label}-{}", std::process::id())) };
        util::run(repo, "git", &["worktree", "add", "-q", "--detach", &wt.path.to_string_lossy(), &format!("origin/{branch}")])?;
        Ok(wt)
    }
}

impl Drop for Worktree<'_> {
    fn drop(&mut self) {
        let _ = util::run(self.repo, "git", &["worktree", "remove", "--force", &self.path.to_string_lossy()]);
    }
}

/// Returns a one-line result for the report (PR url, or why no PR was made).
pub fn run(project: &Path, o: &Opts, cache: &Cache, a: &PrArgs) -> Result<String> {
    let Ok(top) = util::run(project, "git", &["rev-parse", "--show-toplevel"]) else {
        return Ok("not a git repository; report only".into());
    };
    let top = PathBuf::from(top.trim());
    let project = project.canonicalize()?;
    let sub = project.strip_prefix(&top).unwrap_or(Path::new("")).to_path_buf();
    if util::run(&top, "git", &["remote", "get-url", "origin"]).is_err() {
        return Ok("no git remote; report only".into());
    }
    let info: Value = util::run(&top, "gh", &["repo", "view", "--json", "viewerPermission,defaultBranchRef"])
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null);
    let can_push = matches!(info["viewerPermission"].as_str(), Some("ADMIN" | "MAINTAIN" | "WRITE"));
    if !can_push && !a.dry_run {
        return Ok("no push access to origin (or gh can't see it); report only".into());
    }
    let default = match info["defaultBranchRef"]["name"].as_str() {
        Some(b) => b.to_string(),
        None => util::run(&top, "git", &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
            .map(|s| s.trim().trim_start_matches("origin/").to_string())
            .unwrap_or_else(|_| "main".into()),
    };

    // Reuse an open cvescan PR rather than opening a second one.
    let open: Vec<Value> = util::run(&top, "gh", &["pr", "list", "--state", "open", "--json", "number,headRefName,url", "--limit", "100"])
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let existing = open.into_iter().find(|p| p["headRefName"].as_str().is_some_and(|h| h.starts_with("cvescan/")));
    let branch = match &existing {
        Some(p) => p["headRefName"].as_str().unwrap().to_string(),
        None => format!("cvescan/fix-{}", chrono::Local::now().format("%Y-%m-%d-%H%M")),
    };
    let base = if existing.is_some() { &branch } else { &default };
    let name = project.file_name().unwrap().to_string_lossy().into_owned();
    let wt = Worktree::add(&top, base, &format!("{name}-pr"))?;
    let wt_project = wt.path.join(&sub);

    let before = scan::project(&wt_project, o, cache);
    // Reusing a PR: describe everything it fixes relative to the default branch, not just this run.
    let baseline = match existing {
        Some(_) => {
            let main = Worktree::add(&top, &default, &format!("{name}-base"))?;
            scan::project(&main.path.join(&sub), o, cache).report
        }
        None => before.report.clone(),
    };
    let fixable = before.report.vulns.iter().filter(|v| v.fixed_in.is_some()).count()
        + before.report.docker.iter().filter(|d| d.suggested_tag.is_some()).count();
    if fixable == 0 {
        return Ok(format!("nothing fixable on origin/{base}; no PR"));
    }
    let outcome = fix::apply(&wt_project, &before, o, cache);
    for n in &outcome.notes {
        eprintln!("cvescan: {}: {n}", project.display());
    }
    if outcome.changed.is_empty() {
        return Ok("fixes changed no files; no PR".into());
    }
    let after = scan::project(&wt_project, o, cache);

    if a.test {
        run_tests(&wt_project, &after)?;
    }

    let changed: Vec<PathBuf> = outcome.changed.iter().map(|p| p.strip_prefix(&wt.path).unwrap_or(p).to_path_buf()).collect();
    let docker_files: BTreeSet<String> =
        after.files.dockerfiles.iter().chain(&after.files.compose).map(|p| util::rel(&wt.path, p)).collect();
    let after_keys: BTreeSet<String> = after.report.vulns.iter().map(|v| v.key()).collect();
    let fixed: Vec<&VulnFinding> = baseline.vulns.iter().filter(|v| !after_keys.contains(&v.key())).collect();
    if let Err(e) = sanity::check(&wt.path, &changed, &docker_files, a.allow_large_diff) {
        let _ = util::run(&wt.path, "git", &["reset", "-q"]);
        bail!("pre-push check failed, nothing committed: {e}");
    }

    let title = pr_title(&fixed);
    let body = pr_body(&baseline, &after.report, &fixed, &outcome.notes);
    if a.dry_run {
        let diff = util::run(&wt.path, "git", &["diff", "--cached", "--stat"])?;
        let full = util::run(&wt.path, "git", &["diff", "--cached"])?;
        println!("--- dry run: {} (branch {branch}) ---\n{title}\n\n{body}\n{diff}\n{full}", project.display());
        let _ = util::run(&wt.path, "git", &["reset", "-q"]);
        return Ok(format!("dry run: would push {} file(s) to {branch}", changed.len()));
    }

    util::run(&wt.path, "git", &["commit", "-q", "-m", &title, "-m", "Dependency updates by cvescan; no install scripts were run."])?;
    util::run(&wt.path, "git", &["push", "-q", "origin", &format!("HEAD:refs/heads/{branch}")])?;
    match existing {
        Some(p) => {
            let n = p["number"].to_string();
            // REST, not `gh pr edit`: older gh queries the removed projectCards GraphQL field and fails.
            let (t, b) = (format!("title={title}"), format!("body={body}"));
            util::run(&top, "gh", &["api", "-X", "PATCH", &format!("repos/{{owner}}/{{repo}}/pulls/{n}"), "-f", &t, "-f", &b])?;
            Ok(format!("updated {}", p["url"].as_str().unwrap_or(&n)))
        }
        None => {
            let url = util::run(&top, "gh", &["pr", "create", "--base", &default, "--head", &branch, "--title", &title, "--body", &body])?;
            Ok(url.trim().to_string())
        }
    }
}

fn pr_title(fixed: &[&VulnFinding]) -> String {
    let pkgs: BTreeSet<(&str, &str)> = fixed.iter().map(|v| (v.package.as_str(), v.version.as_str())).collect();
    let critical = fixed.iter().filter(|v| v.severity == Severity::Critical).count();
    let count = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut t = format!("cvescan: fix {} in {}", count(fixed.len(), "advisory", "advisories"), count(pkgs.len(), "package", "packages"));
    if critical > 0 {
        t += &format!(" ({critical} critical)");
    }
    t
}

fn pr_body(baseline: &ProjectReport, after: &ProjectReport, fixed: &[&VulnFinding], notes: &[String]) -> String {
    let mut b = String::from("## Security updates by cvescan\n\n");
    if !fixed.is_empty() {
        // One row per package version: its worst severity, how many advisories, and their CVEs.
        let mut rows: BTreeMap<(&str, &str, &str), Vec<&VulnFinding>> = BTreeMap::new();
        for v in fixed {
            rows.entry((v.package.as_str(), v.version.as_str(), v.lockfile.as_str())).or_default().push(v);
        }
        let mut rows: Vec<_> = rows.into_iter().collect();
        rows.sort_by_key(|(k, vs)| (std::cmp::Reverse(vs.iter().map(|v| v.severity).max()), *k));
        b += "### Fixed\n\n| Severity | Package | Was | Advisories | Lockfile |\n|---|---|---|---|---|\n";
        for ((pkg, ver, lock), vs) in rows {
            let ids: BTreeSet<&str> =
                vs.iter().map(|v| v.aliases.iter().find(|a| a.starts_with("CVE-")).unwrap_or(&v.id).as_str()).collect();
            let sev = vs.iter().map(|v| v.severity).max().unwrap();
            b += &format!("| {} | `{pkg}` | {ver} | {} | {lock} |\n", sev.label(), ids.into_iter().collect::<Vec<_>>().join(", "));
        }
    }
    let still: BTreeSet<String> = after.docker.iter().filter(|d| d.suggested_tag.is_some()).map(|d| d.key()).collect();
    let docker: Vec<&DockerFinding> = baseline.docker.iter().filter(|d| d.suggested_tag.is_some() && !still.contains(&d.key())).collect();
    if !docker.is_empty() {
        b += "\n### Docker images\n\n";
        for d in docker {
            b += &format!("- `{}:{}` `{}` → tag `{}` ({})\n", d.file, d.line, d.image, d.suggested_tag.as_deref().unwrap(), d.message);
        }
    }
    if !after.vulns.is_empty() {
        b += "\n### Still unfixed\n\n";
        for v in &after.vulns {
            let why = match &v.fixed_in {
                None => "no fixed version published".to_string(),
                Some(f) => format!("fix {f} needs a manual or major update"),
            };
            b += &format!("- `{}@{}` {} ({}): {why}\n", v.package, v.version, v.id, v.severity.label());
        }
    }
    for n in notes {
        b += &format!("\n> {n}\n");
    }
    b += "\nLockfiles and package.json minimums updated; no install scripts were run. Overrides pin exact versions, so remove them once parent packages catch up. Review before merging.\n";
    b
}

fn run_tests(project: &Path, s: &scan::Scan) -> Result<()> {
    for (kind, lock) in &s.files.lockfiles {
        let dir = lock.parent().unwrap();
        let script = |file: &str| -> Option<String> {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(dir.join(file)).ok()?).ok()?;
            v["scripts"]["test"].as_str().map(String::from)
        };
        let has_test = || script("package.json").is_some_and(|t| !t.contains("no test specified"));
        let steps: Vec<(&str, Vec<&str>)> = match kind {
            LockKind::PackageLock if has_test() => vec![("npm", vec!["ci"]), ("npm", vec!["test"])],
            LockKind::Pnpm if has_test() => vec![("pnpm", vec!["install", "--frozen-lockfile"]), ("pnpm", vec!["test"])],
            LockKind::Yarn if has_test() => vec![("yarn", vec!["install"]), ("yarn", vec!["test"])],
            LockKind::Cargo => vec![("cargo", vec!["test", "--workspace"])],
            LockKind::Composer if script("composer.json").is_some() && util::has_cmd("composer") => {
                vec![("composer", vec!["install", "--no-interaction"]), ("composer", vec!["test"])]
            }
            _ => vec![],
        };
        for (cmd, args) in steps {
            eprintln!("cvescan: {}: {cmd} {}", util::rel(project, dir), args.join(" "));
            util::run(dir, cmd, &args).with_context(|| format!("tests failed in {}; no PR", dir.display()))?;
        }
    }
    Ok(())
}
