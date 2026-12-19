mod cache;
mod config;
mod discover;
mod docker;
mod fix;
mod lockfiles;
mod model;
mod net;
mod osv;
mod outdated;
mod pr;
mod remote;
mod report;
mod sanity;
mod scan;
mod util;

use clap::Parser;
use model::{Eco, ProjectReport, Severity};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Find vulnerable and outdated dependencies (npm, pnpm, yarn, cargo, composer, Docker); optionally fix them and open PRs.
#[derive(Parser, Debug)]
#[command(version)]
struct Args {
    /// Project folder or GitHub URL; with -r, a folder whose subfolders are projects
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Treat each subfolder of PATH as a project
    #[arg(short, long)]
    recursive: bool,
    /// How deep to look for lockfiles inside a project
    #[arg(long, default_value_t = 4)]
    depth: usize,
    /// Only these ecosystems
    #[arg(long, value_delimiter = ',')]
    only: Vec<Eco>,
    /// Skip these ecosystems
    #[arg(long, value_delimiter = ',')]
    skip: Vec<Eco>,
    /// Minimum severity to show
    #[arg(long)]
    severity: Option<Severity>,
    /// Also list outdated packages and images
    #[arg(long)]
    outdated: bool,
    /// Hide transitive dependencies
    #[arg(long)]
    direct_only: bool,
    /// Output JSON
    #[arg(long, conflicts_with_all = ["markdown", "sarif"])]
    json: bool,
    /// Output a Markdown report
    #[arg(long, conflicts_with = "sarif")]
    markdown: bool,
    /// Output SARIF 2.1.0 (GitHub code scanning)
    #[arg(long)]
    sarif: bool,
    /// Exit 1 if any finding is at or above this severity
    #[arg(long)]
    fail_on: Option<Severity>,
    /// Advisory id to hide (GHSA, CVE, RUSTSEC...); repeatable
    #[arg(long = "ignore", value_name = "ID")]
    ignore: Vec<String>,
    /// Use cached advisory data only
    #[arg(long)]
    offline: bool,
    /// Only show findings that are new since the last --since-last run
    #[arg(long)]
    since_last: bool,
    /// Update vulnerable dependencies in place (lockfiles + package.json; no installs, no install scripts)
    #[arg(long)]
    fix: bool,
    /// Allow major-version bumps when fixing
    #[arg(long)]
    major: bool,
    /// Fixes only use releases at least this many days old (critical advisories excepted); 0 disables [default: 7]
    #[arg(long, value_name = "DAYS")]
    min_age: Option<u32>,
    /// With --pr: run the project's tests before opening the PR
    #[arg(long, requires = "pr")]
    test: bool,
    /// Fix in a temporary worktree, commit, push and open a PR per project
    #[arg(long, conflicts_with = "fix")]
    pr: bool,
    /// With --pr: run every step and check, show the diff, commit and push nothing
    #[arg(long, requires = "pr")]
    dry_run: bool,
    /// With --pr: allow a lockfile that changed almost entirely (looks like a full rewrite)
    #[arg(long, requires = "pr")]
    allow_large_diff: bool,
    /// Scan OS packages inside Docker images with trivy or grype, if installed
    #[arg(long)]
    image_scan: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("cvescan: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Args) -> anyhow::Result<ExitCode> {
    let _ = rayon::ThreadPoolBuilder::new().num_threads(16).build_global(); // network-bound work
    util::remove_stale_temp();
    let cache = cache::Cache::new(args.offline);
    // A GitHub URL is cloned to a temp folder (deleted when `_clone` drops) and scanned like a local path.
    let shown = args.path.to_string_lossy().into_owned();
    let repo = remote::parse(&shown).filter(|_| !args.path.exists());
    if repo.is_some() && args.fix {
        anyhow::bail!("--fix edits files in place, which means nothing for a temporary clone; use --pr to get the fixes as a pull request");
    }
    let _clone = repo.as_ref().map(remote::clone).transpose()?;
    // Canonical so "./" or "." gets a real project name.
    let scan_path = _clone.as_ref().map(|c| c.path.clone()).unwrap_or_else(|| args.path.canonicalize().unwrap_or(args.path.clone()));
    if !scan_path.is_dir() {
        anyhow::bail!("{shown} is not a folder or a GitHub URL");
    }
    let global = config::global()?;
    let scanner = if args.image_scan { ["trivy", "grype"].into_iter().find(|t| util::has_cmd(t)) } else { None };

    let mut reports: Vec<ProjectReport> = Vec::new();
    let mut fail_on = args.fail_on;
    for root in discover::projects(&scan_path, args.recursive) {
        let cfg = global.merge(config::load(&root.join(".cvescan.toml"))?);
        let only = if args.only.is_empty() { cfg.only.clone() } else { args.only.clone() };
        let skip: Vec<Eco> = args.skip.iter().chain(&cfg.skip).copied().collect();
        let o = scan::Opts {
            ecos: [Eco::Npm, Eco::Cargo, Eco::Composer, Eco::Docker]
                .into_iter()
                .filter(|e| (only.is_empty() || only.contains(e)) && !skip.contains(e))
                .collect(),
            severity: args.severity.or(cfg.severity),
            fail_on: args.fail_on.or(cfg.fail_on),
            ignore: args.ignore.iter().chain(&cfg.ignore).cloned().collect(),
            exclude: cfg.exclude.clone(),
            outdated: args.outdated || cfg.outdated.unwrap_or(false),
            direct_only: args.direct_only || cfg.direct_only.unwrap_or(false),
            depth: args.depth,
            major: args.major,
            min_age: args.min_age.or(cfg.min_age).unwrap_or(7),
            scanner,
        };
        fail_on = fail_on.or(o.fail_on);

        let mut s = scan::project(&root, &o, &cache);
        if args.image_scan && scanner.is_none() && !s.files.dockerfiles.is_empty() {
            s.report.notes.push("--image-scan: neither trivy nor grype is installed; skipped".into());
        }
        if args.fix {
            let out = fix::apply(&root, &s, &o, &cache);
            let before = s.report.vulns.len();
            let mut notes = std::mem::take(&mut s.report.notes);
            s = scan::project(&root, &o, &cache);
            notes.extend(out.notes);
            notes.push(format!("--fix changed {} file(s); {} of {before} vulnerabilities remain", out.changed.len(), s.report.vulns.len()));
            s.report.notes = notes;
        }
        if args.pr {
            let pa = pr::PrArgs { dry_run: args.dry_run, test: args.test, allow_large_diff: args.allow_large_diff };
            match pr::run(&root, &o, &cache, &pa) {
                Ok(msg) => s.report.pr = Some(msg),
                Err(e) => s.report.errors.push(format!("--pr: {e:#}")),
            }
        }
        // With -r, folders with nothing to scan are just not projects; skip them quietly.
        if !(args.recursive && s.report.files_checked == 0) {
            if let Some(r) = &repo {
                // Show the repo, not the temp folder that is about to be deleted.
                let sub = root.strip_prefix(&scan_path).unwrap_or(Path::new(""));
                s.report.name = format!("{}/{}", r.owner, r.name);
                s.report.path = if sub.as_os_str().is_empty() { PathBuf::from(&shown) } else { PathBuf::from(&shown).join(sub) };
            }
            reports.push(s.report);
        }
    }

    if args.since_last {
        since_last(&cache, &mut reports);
    }
    let fmt = match (args.json, args.markdown, args.sarif) {
        (true, ..) => report::Format::Json,
        (_, true, _) => report::Format::Markdown,
        (.., true) => report::Format::Sarif,
        _ => report::Format::Table,
    };
    if reports.is_empty() {
        eprintln!("cvescan: no lockfiles or Docker files found under {shown} (depth {})", args.depth);
    }
    println!("{}", report::render(&reports, fmt));

    if reports.iter().any(|r| !r.errors.is_empty()) {
        return Ok(ExitCode::from(2));
    }
    Ok(match fail_on {
        Some(min) if report::fails(&reports, min) => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    })
}

/// Drop findings already seen by the previous --since-last run, then remember everything current.
fn since_last(cache: &cache::Cache, reports: &mut [ProjectReport]) {
    let path = cache.dir.join("seen.json");
    let seen: BTreeSet<String> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut now = BTreeSet::new();
    for r in reports.iter_mut() {
        let p = r.path.display().to_string();
        r.vulns.retain(|v| {
            let k = format!("{p}|{}", v.key());
            now.insert(k.clone());
            !seen.contains(&k)
        });
        r.docker.retain(|d| {
            let k = format!("{p}|{}", d.key());
            now.insert(k.clone());
            !seen.contains(&k)
        });
    }
    let _ = std::fs::write(&path, serde_json::to_vec(&now).unwrap());
}
