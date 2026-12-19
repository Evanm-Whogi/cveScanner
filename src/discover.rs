use crate::model::LockKind;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const SKIP_DIRS: &[&str] = &["node_modules", ".next", "target", "vendor", "dist", ".git"];
const MANIFESTS: &[&str] = &["package.json", "Cargo.toml", "composer.json"];

#[derive(Default, Debug)]
pub struct Files {
    pub lockfiles: Vec<(LockKind, PathBuf)>,
    pub manifests: Vec<PathBuf>,
    pub dockerfiles: Vec<PathBuf>,
    pub compose: Vec<PathBuf>,
    pub notes: Vec<String>,
}

/// Project roots: the path itself, or each subfolder of it with --recursive.
pub fn projects(path: &Path, recursive: bool) -> Vec<PathBuf> {
    // A folder with its own lockfile or Docker file is a project even with -r (e.g. `-r ~/projects/some-app`).
    let is_project = std::fs::read_dir(path).into_iter().flatten().flatten().any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        LockKind::from_name(&n).is_some() || is_dockerfile(&n) || is_compose(&n)
    });
    if !recursive || is_project {
        return vec![path.to_path_buf()];
    }
    let mut out: Vec<PathBuf> = std::fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

pub fn is_dockerfile(name: &str) -> bool {
    name == "Dockerfile" || name.starts_with("Dockerfile.") || name.ends_with(".Dockerfile") || name == "Containerfile"
}

pub fn is_compose(name: &str) -> bool {
    (name.starts_with("docker-compose") || name.starts_with("compose")) && (name.ends_with(".yml") || name.ends_with(".yaml"))
}

/// Every lockfile, manifest and Docker file under root. `exclude` holds path prefixes relative to root.
pub fn files(root: &Path, depth: usize, exclude: &[String]) -> Files {
    let mut f = Files::default();
    let walker = WalkDir::new(root).max_depth(depth).into_iter().filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        let rel = e.path().strip_prefix(root).unwrap_or(e.path()).to_string_lossy();
        // shortcut: exclude is a plain path prefix ("legacy/" or "legacy/**"), not a full glob.
        !(e.depth() > 0 && e.file_type().is_dir() && SKIP_DIRS.contains(&name.as_ref()))
            && !exclude.iter().any(|x| !rel.is_empty() && rel.starts_with(x.trim_end_matches("**").trim_end_matches('/')))
    });
    let mut npm_locks: BTreeMap<PathBuf, Vec<(LockKind, PathBuf)>> = BTreeMap::new();
    for e in walker.flatten() {
        if !e.file_type().is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy();
        let p = e.path().to_path_buf();
        if let Some(kind) = LockKind::from_name(&name) {
            match kind {
                LockKind::PackageLock | LockKind::Pnpm | LockKind::Yarn => {
                    npm_locks.entry(p.parent().unwrap().to_path_buf()).or_default().push((kind, p))
                }
                _ => f.lockfiles.push((kind, p)),
            }
        } else if MANIFESTS.contains(&name.as_ref()) {
            f.manifests.push(p);
        } else if is_dockerfile(&name) {
            f.dockerfiles.push(p);
        } else if is_compose(&name) {
            f.compose.push(p);
        }
    }
    // Two JS lockfiles in one folder: trust package.json's packageManager, else pnpm > yarn > npm.
    for (dir, mut locks) in npm_locks {
        if locks.len() > 1 {
            let pm = std::fs::read_to_string(dir.join("package.json"))
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v["packageManager"].as_str().map(|s| s.split('@').next().unwrap_or("").to_string()));
            let want = match pm.as_deref() {
                Some("pnpm") => LockKind::Pnpm,
                Some("yarn") => LockKind::Yarn,
                Some("npm") => LockKind::PackageLock,
                _ => {
                    [LockKind::Pnpm, LockKind::Yarn, LockKind::PackageLock].into_iter().find(|k| locks.iter().any(|(l, _)| l == k)).unwrap()
                }
            };
            let names: Vec<String> = locks.iter().map(|(_, p)| p.file_name().unwrap().to_string_lossy().into()).collect();
            locks.retain(|(k, _)| *k == want);
            f.notes.push(format!(
                "{}: found {}; using {} and ignoring the others (stale duplicate lockfile?)",
                Some(crate::util::rel(root, &dir)).filter(|s| !s.is_empty()).unwrap_or(".".into()),
                names.join(" + "),
                locks[0].1.file_name().unwrap().to_string_lossy()
            ));
        }
        f.lockfiles.extend(locks);
    }
    f.lockfiles.sort_by(|a, b| a.1.cmp(&b.1));
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_package_manager_lockfile() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::write(r.join("package.json"), r#"{"packageManager":"pnpm@10.0.0"}"#).unwrap();
        std::fs::write(r.join("package-lock.json"), "{}").unwrap();
        std::fs::write(r.join("pnpm-lock.yaml"), "").unwrap();
        std::fs::create_dir_all(r.join("node_modules/x")).unwrap();
        std::fs::write(r.join("node_modules/x/package-lock.json"), "{}").unwrap();
        std::fs::write(r.join("Dockerfile"), "FROM node:22").unwrap();
        std::fs::write(r.join("docker-compose.prod.yml"), "").unwrap();
        let f = files(r, 4, &[]);
        assert_eq!(f.lockfiles.len(), 1);
        assert_eq!(f.lockfiles[0].0, LockKind::Pnpm);
        assert_eq!(f.notes.len(), 1);
        assert_eq!((f.dockerfiles.len(), f.compose.len(), f.manifests.len()), (1, 1, 1));
    }
}
