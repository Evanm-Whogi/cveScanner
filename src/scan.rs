use crate::cache::Cache;
use crate::discover::{self, Files};
use crate::lockfiles::{self, Direct};
use crate::model::*;
use crate::{docker, osv, outdated, util};
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Effective settings for one project (flags merged over config files).
#[derive(Clone, Debug)]
pub struct Opts {
    pub ecos: Vec<Eco>,
    pub severity: Option<Severity>,
    pub fail_on: Option<Severity>,
    pub ignore: HashSet<String>,
    pub exclude: Vec<String>,
    pub outdated: bool,
    pub direct_only: bool,
    pub depth: usize,
    pub major: bool,
    /// Fixes only use releases at least this many days old, except for critical advisories.
    pub min_age: u32,
    pub scanner: Option<&'static str>,
}

pub struct Scan {
    pub report: ProjectReport,
    pub files: Files,
    pub direct: Direct,
}

pub fn project(root: &Path, o: &Opts, cache: &Cache) -> Scan {
    let files = discover::files(root, o.depth, &o.exclude);
    let mut rep = ProjectReport {
        name: root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| root.display().to_string()),
        path: root.to_path_buf(),
        ..Default::default()
    };
    rep.notes.append(&mut files.notes.clone());
    rep.files_checked = files.lockfiles.len() + files.dockerfiles.len() + files.compose.len();
    let direct = lockfiles::direct_names(&files.manifests);
    let lockfiles: Vec<(LockKind, PathBuf)> = files.lockfiles.iter().filter(|(k, _)| o.ecos.contains(&k.eco())).cloned().collect();

    let pkgs = packages(root, &lockfiles, &direct, &mut rep);
    rep.vulns = vulns(root, &pkgs, o, cache, &mut rep.notes, &mut rep.errors);

    if o.outdated {
        let mut direct_pkgs: Vec<&Package> = pkgs.iter().filter(|p| p.direct).collect();
        direct_pkgs.sort_by(|a, b| (a.eco, &a.name, &a.version, &a.lockfile).cmp(&(b.eco, &b.name, &b.version, &b.lockfile)));
        direct_pkgs.dedup_by(|a, b| a.eco == b.eco && a.name == b.name && a.version == b.version && a.lockfile == b.lockfile);
        // shortcut: only direct deps are checked for newer versions; transitive ones aren't actionable and would mean thousands of lookups.
        let res: Vec<_> = direct_pkgs.par_iter().map(|p| (p, outdated::latest(p.eco, &p.name, cache))).collect();
        let mut failed = 0;
        for (p, r) in res {
            match r {
                Ok(Some(latest)) if util::ver_gt(&latest, &p.version) => rep.outdated.push(Outdated {
                    ecosystem: p.eco,
                    package: p.name.clone(),
                    current: p.version.clone(),
                    latest,
                    lockfile: util::rel(root, &p.lockfile),
                }),
                Err(_) => failed += 1,
                _ => {}
            }
        }
        if failed > 0 {
            rep.notes.push(format!("{failed} packages: latest version lookup failed"));
        }
    }

    if o.ecos.contains(&Eco::Docker) {
        let ctx = docker::Ctx { cache, major: o.major, scanner: o.scanner };
        let mut d = docker::scan(root, &files, &ctx, &mut rep.notes, &mut rep.errors);
        d.retain(|f| f.severity.passes(o.severity) || !f.is_security());
        d.retain(|f| f.is_security() || o.outdated);
        rep.docker = d;
    }
    rep.vulns.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.package.cmp(&b.package)));
    rep.docker.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    Scan { report: rep, files, direct }
}

pub fn packages(root: &Path, lockfiles: &[(LockKind, PathBuf)], direct: &Direct, rep: &mut ProjectReport) -> Vec<Package> {
    let mut pkgs = Vec::new();
    for (kind, path) in lockfiles {
        match lockfiles::parse(*kind, path) {
            Ok(list) => pkgs.extend(list.into_iter().map(|(name, version)| Package {
                eco: kind.eco(),
                direct: direct.get(&kind.eco()).is_some_and(|d| d.contains_key(&name)),
                name,
                version,
                lockfile: path.clone(),
            })),
            Err(e) => rep.errors.push(format!("{}: could not parse: {e}", util::rel(root, path))),
        }
    }
    pkgs
}

pub fn vulns(
    root: &Path,
    pkgs: &[Package],
    o: &Opts,
    cache: &Cache,
    notes: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> Vec<VulnFinding> {
    let mut keys: Vec<osv::PkgKey> = pkgs.iter().map(|p| (p.eco, p.name.clone(), p.version.clone())).collect();
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        return vec![];
    }
    let (advs, warnings) = match osv::check(&keys, cache) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("OSV query failed, packages not checked: {e}"));
            return vec![];
        }
    };
    notes.extend(warnings);
    let mut out = Vec::new();
    for p in pkgs {
        if o.direct_only && !p.direct {
            continue;
        }
        for a in advs.get(&(p.eco, p.name.clone(), p.version.clone())).into_iter().flatten() {
            if o.ignore.contains(&a.id) || a.aliases.iter().any(|x| o.ignore.contains(x)) || !a.severity.passes(o.severity) {
                continue;
            }
            out.push(VulnFinding {
                ecosystem: p.eco,
                package: p.name.clone(),
                version: p.version.clone(),
                direct: p.direct,
                lockfile: util::rel(root, &p.lockfile),
                id: a.id.clone(),
                aliases: a.aliases.clone(),
                summary: a.summary.clone(),
                severity: a.severity,
                fixed_in: a.fixed_in.clone(),
            });
        }
    }
    out
}
