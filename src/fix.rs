use crate::cache::Cache;
use crate::model::*;
use crate::scan::{self, Opts, Scan};
use crate::{docker, outdated, util};
use anyhow::Result;
use rayon::prelude::*;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const NPM_FLAGS: &[&str] = &["--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"];

pub struct Outcome {
    pub changed: Vec<PathBuf>,
    pub notes: Vec<String>,
}

/// What every fix step needs: the project, its scan, the options and the cache.
struct Ctx<'a> {
    root: &'a Path,
    s: &'a Scan,
    o: &'a Opts,
    cache: &'a Cache,
}

/// Update vulnerable dependencies and Docker tags in place. No installs, no install scripts.
pub fn apply(root: &Path, s: &Scan, o: &Opts, cache: &Cache) -> Outcome {
    let cx = Ctx { root, s, o, cache };
    let mut watched: Vec<PathBuf> = s.files.lockfiles.iter().map(|(_, p)| p.clone()).collect();
    watched.extend(s.files.manifests.iter().chain(&s.files.dockerfiles).chain(&s.files.compose).cloned());
    let before: HashMap<PathBuf, Option<Vec<u8>>> = watched.iter().map(|p| (p.clone(), std::fs::read(p).ok())).collect();
    let mut notes = Vec::new();

    let mut by_lock: BTreeMap<&str, Vec<&VulnFinding>> = BTreeMap::new();
    for v in s.report.vulns.iter().filter(|v| v.fixed_in.is_some()) {
        by_lock.entry(v.lockfile.as_str()).or_default().push(v);
    }
    for (rel, vulns) in by_lock {
        let path = root.join(rel);
        let Some(kind) = s.files.lockfiles.iter().find(|(_, p)| *p == path).map(|(k, _)| *k) else { continue };
        let mut n = Vec::new();
        if let Err(e) = fix_lock(&cx, &path, kind, &vulns, &mut n) {
            n.push(format!("fix failed: {e}"));
        }
        notes.extend(n.into_iter().map(|m| format!("{rel}: {m}")));
    }

    // Docker: one new tag per image line, the highest one any finding suggests.
    let mut tags: BTreeMap<(String, usize), String> = BTreeMap::new();
    for d in s.report.docker.iter().filter(|d| d.suggested_tag.is_some()) {
        let t = d.suggested_tag.clone().unwrap();
        let num = |t: &str| util::parse_ver(t.trim_start_matches('v').split(['-', '_']).next().unwrap_or(""));
        let e = tags.entry((d.file.clone(), d.line)).or_insert(t.clone());
        if num(&t) > num(e) {
            *e = t;
        }
    }
    for ((file, line), tag) in tags {
        if let Err(e) = docker::set_tag(&root.join(&file), line, &tag) {
            notes.push(format!("{file}:{line}: {e}"));
        }
    }

    let changed = watched.into_iter().filter(|p| std::fs::read(p).ok() != before[p]).collect();
    Outcome { changed, notes }
}

fn allowed(v: &VulnFinding, o: &Opts) -> bool {
    v.fixed_in.as_ref().is_some_and(|f| o.major || util::same_major(f, &v.version))
}

/// Vulnerabilities still in one lockfile after an update step.
fn remaining(cx: &Ctx, path: &Path, kind: LockKind) -> Vec<VulnFinding> {
    let mut rep = ProjectReport::default();
    let pkgs = scan::packages(cx.root, &[(kind, path.to_path_buf())], &cx.s.direct, &mut rep);
    scan::vulns(cx.root, &pkgs, cx.o, cx.cache, &mut rep.notes, &mut rep.errors).into_iter().filter(|v| allowed(v, cx.o)).collect()
}

/// (name, installed version) -> exact version to move to, honouring --min-age.
type Targets = BTreeMap<(String, String), String>;

/// `--before=<date>` for npm (and pnpm 10.16+'s minimum-release-age) so resolution skips young releases.
fn cutoff(o: &Opts) -> Option<chrono::DateTime<chrono::Utc>> {
    (o.min_age > 0).then(|| chrono::Utc::now() - chrono::Duration::days(o.min_age as i64))
}

/// Returns the targets and whether any is a critical fix younger than --min-age.
fn targets(eco: Eco, vulns: &[&VulnFinding], o: &Opts, cache: &Cache, notes: &mut Vec<String>) -> (Targets, bool) {
    // Per installed package version: the highest fix any advisory needs, and whether any is critical.
    let mut need: BTreeMap<(String, String), (String, bool)> = BTreeMap::new();
    // Fixes that need a major bump (without --major) are left to the final report, so they don't
    // block the in-major fixes for the same package.
    for v in vulns.iter().filter(|v| allowed(v, o)) {
        let fixed = v.fixed_in.clone().unwrap();
        let e = need.entry((v.package.clone(), v.version.clone())).or_insert((fixed.clone(), false));
        if util::ver_gt(&fixed, &e.0) {
            e.0 = fixed;
        }
        e.1 |= v.severity == Severity::Critical;
    }
    for v in vulns.iter().filter(|v| !allowed(v, o)) {
        if !need.contains_key(&(v.package.clone(), v.version.clone())) {
            let msg = format!(
                "{} {} left as is: fix {} needs a major bump (--major)",
                v.package,
                v.version,
                v.fixed_in.as_deref().unwrap_or("?")
            );
            if !notes.contains(&msg) {
                notes.push(msg);
            }
        }
    }
    let now = chrono::Utc::now();
    let picked: Vec<_> = need
        .into_par_iter()
        .map(|((name, ver), (fixed, critical))| {
            let r = outdated::releases(eco, &name, cache)
                .map_err(|e| format!("could not list releases: {e}"))
                .and_then(|rel| outdated::pick_target(&rel, &ver, &fixed, critical, o.min_age, o.major, now));
            (name, ver, r)
        })
        .collect();
    let mut out = Targets::new();
    let mut fresh = false;
    for (name, ver, r) in picked {
        match r {
            Ok((t, age)) => {
                if age < o.min_age as i64 {
                    fresh = true;
                    notes.push(format!("{name} {ver} -> {t}: only {age} day(s) old, used anyway because the advisory is critical"));
                }
                out.insert((name, ver), t);
            }
            Err(why) => notes.push(format!("{name} {ver} left as is: {why}")),
        }
    }
    (out, fresh)
}

fn fix_lock(cx: &Ctx, path: &Path, kind: LockKind, vulns: &[&VulnFinding], notes: &mut Vec<String>) -> Result<()> {
    let (s, o) = (cx.s, cx.o);
    let dir = path.parent().unwrap();
    // Exact versions instead of "update to newest in range", so nothing younger than --min-age slips in.
    let (t, fresh) = targets(kind.eco(), vulns, o, cx.cache, notes);
    if t.is_empty() {
        return Ok(());
    }
    let locked = crate::lockfiles::parse(kind, path)?;
    let before = cutoff(o).map(|c| format!("--before={}", c.format("%Y-%m-%dT%H:%M:%SZ")));
    // With a fresh critical target, --before would make npm refuse it; exact pins still hold the rest.
    let npm_flags: Vec<&str> = NPM_FLAGS.iter().copied().chain(before.as_deref().filter(|_| !fresh)).collect();
    match kind {
        LockKind::PackageLock => {
            // 1. In-range updates, limited to releases older than the cutoff.
            let names: BTreeSet<&str> = t.keys().map(|(n, _)| n.as_str()).collect();
            let names: Vec<&str> = names.into_iter().collect();
            util::run(dir, "npm", &[&["update"], &npm_flags[..], &names].concat())?;
            // 2. Direct deps still vulnerable: install the target where declared (saves "^target", locks target).
            for v in remaining(cx, path, kind).iter().filter(|v| v.direct) {
                let Some(target) = t.get(&(v.package.clone(), v.version.clone())) else { continue };
                for m in s.direct.get(&Eco::Npm).and_then(|d| d.get(&v.package)).into_iter().flatten() {
                    let Ok(ws) = m.parent().unwrap().strip_prefix(dir) else { continue };
                    let spec = format!("{}@{target}", v.package);
                    let ws = ws.to_string_lossy();
                    let mut args = vec!["install", spec.as_str()];
                    if !ws.is_empty() {
                        args.extend(["-w", &ws]);
                    }
                    util::run(dir, "npm", &[&args, &npm_flags[..]].concat())?;
                }
            }
            // 3. Deps of deps: pin via overrides (npm refuses overrides for the root's own direct deps).
            let root_direct = crate::lockfiles::direct_names(&[dir.join("package.json")]);
            let rest: Targets = remaining(cx, path, kind)
                .into_iter()
                .filter(|v| !root_direct.get(&Eco::Npm).is_some_and(|d| d.contains_key(&v.package)))
                .filter_map(|v| {
                    let k = (v.package, v.version);
                    t.get(&k).map(|target| (k, target.clone()))
                })
                .collect();
            if add_overrides(&dir.join("package.json"), &["overrides"], &rest, &locked)? {
                util::run(dir, "npm", &[&["install"], &npm_flags[..]].concat())?;
            }
            // 4. Record the fix in package.json too; re-sync so npm ci sees matching specs.
            if raise_floors(dir, kind, path, &t, s)? {
                util::run(dir, "npm", &[&["install"], &npm_flags[..]].concat())?;
            }
        }
        LockKind::Pnpm => {
            // pnpm applies overrides to direct deps too, so one mechanism covers everything.
            // pnpm 10.16+ honours minimum-release-age (minutes) for newly resolved deps; older pnpm ignores it.
            let age = format!("--config.minimum-release-age={}", if fresh { 0 } else { o.min_age * 24 * 60 });
            let install = ["install", "--lockfile-only", "--ignore-scripts", age.as_str()];
            if add_overrides(&dir.join("package.json"), &["pnpm", "overrides"], &t, &locked)? {
                util::run(dir, "pnpm", &install)?;
            }
            // Record the fix in workspace package.json files too; re-sync the importers' specifiers.
            if raise_floors(dir, kind, path, &t, s)? {
                util::run(dir, "pnpm", &install)?;
            }
        }
        LockKind::Yarn => {
            let names: Vec<&str> = t.keys().map(|(n, _)| n.as_str()).collect();
            anyhow::bail!("automatic fixes for yarn.lock are not supported; update these manually: {}", names.join(", "))
        }
        LockKind::Cargo => {
            for ((name, ver), target) in &t {
                if let Err(e) = util::run(dir, "cargo", &["update", "-p", &format!("{name}@{ver}"), "--precise", target]) {
                    notes.push(format!("{name} {ver} -> {target}: {e}"));
                }
            }
        }
        LockKind::Composer => {
            if !util::has_cmd("composer") {
                anyhow::bail!(
                    "composer is not installed; can't update {}",
                    t.keys().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")
                );
            }
            let mut args =
                vec!["update".to_string(), "--no-scripts".into(), "--no-install".into(), "--no-plugins".into(), "--no-interaction".into()];
            for ((name, _), target) in &t {
                args.push(name.clone());
                args.push(format!("--with={name}:{target}"));
            }
            util::run(dir, "composer", &args.iter().map(String::as_str).collect::<Vec<_>>())?;
        }
    }
    Ok(())
}

/// Pin each target exactly under the given key path. True if anything changed.
/// Plain "name" key when every locked copy is in the target's major (npm ignores "name@version"
/// keys for exact pins); otherwise "name@version" so other majors are untouched. Exact values,
/// not "^target", so the resolver can't pick a release younger than --min-age.
fn add_overrides(manifest: &Path, key: &[&str], targets: &Targets, locked: &[(String, String)]) -> Result<bool> {
    if targets.is_empty() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(manifest)?;
    let mut v: Value = serde_json::from_str(&text)?;
    let mut obj = &mut v;
    for k in key {
        obj = obj
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("package.json is not an object"))?
            .entry(*k)
            .or_insert_with(|| Value::Object(Map::new()));
    }
    let map = obj.as_object_mut().ok_or_else(|| anyhow::anyhow!("{} is not an object", key.join(".")))?;
    let mut added = false;
    for ((name, ver), target) in targets {
        let one_major = locked.iter().filter(|(n, _)| n == name).all(|(_, v)| util::same_major(v, target));
        let k = if one_major { name.clone() } else { format!("{name}@{ver}") };
        let current = map.get(&k).and_then(|v| v.as_str()).map(|v| v.trim_start_matches(['^', '~']).to_string());
        if current.is_none_or(|c| util::ver_gt(target, &c)) {
            map.insert(k, Value::from(target.clone()));
            added = true;
        }
    }
    write_json(manifest, &text, &v)?;
    Ok(added)
}

/// Write JSON keeping key order and the file's indent width.
fn write_json(path: &Path, original: &str, v: &Value) -> Result<()> {
    let indent = original.lines().nth(1).map(|l| l.len() - l.trim_start().len()).filter(|n| *n > 0).unwrap_or(2);
    let mut out = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(&b"        "[..indent.min(8)]);
    serde::Serialize::serialize(v, &mut serde_json::Serializer::with_formatter(&mut out, fmt))?;
    out.push(b'\n');
    std::fs::write(path, out)?;
    Ok(())
}

/// "^1.4.10" -> "^1.7.30": the declared minimum for `name`, raised to `to` if it is a plain
/// ^/~/>=/exact version in the same major. Other specs (ranges, tags, workspace:) are left alone.
pub fn raised_spec(spec: &str, to: &str) -> Option<String> {
    let (prefix, floor) = match spec.find(|c: char| c.is_ascii_digit()) {
        Some(i) if matches!(&spec[..i], "" | "^" | "~" | ">=") => (&spec[..i], &spec[i..]),
        _ => return None,
    };
    let floor_v = semver::Version::parse(floor).ok()?;
    (util::same_major(floor, to) && util::parse_ver(to)? > floor_v).then(|| format!("{prefix}{to}"))
}

/// Raise direct-dependency minimums in the package.json files under `dir` to the version now locked,
/// so package.json records the fix too. Returns true if any file changed (the lockfile then needs a re-sync).
fn raise_floors(dir: &Path, kind: LockKind, path: &Path, t: &Targets, s: &Scan) -> Result<bool> {
    let locked = crate::lockfiles::parse(kind, path)?;
    let mut changed = false;
    let direct = s.direct.get(&Eco::Npm);
    for ((name, _), target) in t {
        // Lowest locked copy that has the fix: what this dep resolves to now.
        let Some(now) = locked
            .iter()
            .filter(|(n, v)| n == name && !util::ver_gt(target, v))
            .map(|(_, v)| v)
            .min_by(|a, b| util::parse_ver(a).cmp(&util::parse_ver(b)))
        else {
            continue;
        };
        for m in direct.and_then(|d| d.get(name)).into_iter().flatten().filter(|m| m.starts_with(dir)) {
            let text = std::fs::read_to_string(m)?;
            let mut v: Value = serde_json::from_str(&text)?;
            let mut touched = false;
            for section in ["dependencies", "devDependencies", "optionalDependencies"] {
                let Some(spec) = v[section][name].as_str() else { continue };
                if let Some(new) = raised_spec(spec, now) {
                    v[section][name] = Value::from(new);
                    touched = true;
                }
            }
            if touched {
                write_json(m, &text, &v)?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raises_only_plain_floors() {
        assert_eq!(raised_spec("^1.4.10", "1.7.30").as_deref(), Some("^1.7.30"));
        assert_eq!(raised_spec("~4.7.8", "4.7.10").as_deref(), Some("~4.7.10"));
        assert_eq!(raised_spec(">=2.0.0", "2.0.8").as_deref(), Some(">=2.0.8"));
        assert_eq!(raised_spec("1.4.10", "1.7.30").as_deref(), Some("1.7.30"));
        assert_eq!(raised_spec("^1.7.30", "1.7.30"), None); // already there
        assert_eq!(raised_spec("^1.4.10", "2.0.0"), None); // other major
        assert_eq!(raised_spec("^0.34.5", "0.35.6"), None); // 0.x minor is a major
        for spec in ["workspace:*", "latest", "1.x", "^1.0.0 || ^2.0.0", "npm:other@1"] {
            assert_eq!(raised_spec(spec, "1.7.30"), None, "{spec}");
        }
    }

    #[test]
    fn overrides_keep_order_and_indent() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("package.json");
        std::fs::write(&p, "{\n    \"name\": \"x\",\n    \"dependencies\": {}\n}\n").unwrap();
        let t: Targets = [(("ws".to_string(), "8.0.0".to_string()), "8.17.1".to_string())].into();
        let locked = vec![("ws".to_string(), "8.0.0".to_string()), ("ws".to_string(), "7.5.0".to_string())];
        assert!(add_overrides(&p, &["pnpm", "overrides"], &t, &locked).unwrap());
        assert!(!add_overrides(&p, &["pnpm", "overrides"], &t, &locked).unwrap());
        assert!(add_overrides(&p, &["pnpm", "overrides"], &t, &locked[..1]).unwrap());
        let s = std::fs::read_to_string(&p).unwrap();
        assert!(s.starts_with("{\n    \"name\": \"x\",\n    \"dependencies\": {},\n    \"pnpm\""), "{s}");
        assert!(s.contains("\"ws@8.0.0\": \"8.17.1\"") && s.contains("\"ws\": \"8.17.1\""), "{s}");
    }
}
