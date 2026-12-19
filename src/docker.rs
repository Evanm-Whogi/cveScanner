use crate::cache::{Cache, HOUR};
use crate::discover::Files;
use crate::model::{DockerFinding, Severity};
use crate::{net, util};
use anyhow::{Result, bail};
use rayon::prelude::*;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// One image reference in a Dockerfile FROM or a compose `image:`.
#[derive(Debug, Clone)]
pub struct Use {
    pub file: PathBuf,
    pub line: usize,
    /// With ARG/env defaults substituted.
    pub image: String,
    /// As written, possibly containing ${VAR}.
    pub raw: String,
    /// The ARG whose default the image depends on: (name, line).
    pub arg: Option<(String, usize)>,
}

static VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{(\w+)(?::?-([^}]*))?\}|\$(\w+)").unwrap());
static SHAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(v?)(\d+(?:\.\d+){0,3})([-_].*)?$").unwrap());

/// Substitute ${VAR}, $VAR and ${VAR:-default}; None if any variable has no value.
fn substitute(s: &str, args: &HashMap<String, (String, usize)>) -> Option<(String, Option<(String, usize)>)> {
    let mut used = None;
    let mut ok = true;
    let out = VAR.replace_all(s, |c: &regex::Captures| {
        let name = c.get(1).or(c.get(3)).unwrap().as_str();
        if let Some((v, line)) = args.get(name).filter(|(v, _)| !v.is_empty()) {
            used = Some((name.to_string(), *line));
            v.clone()
        } else if let Some(d) = c.get(2) {
            d.as_str().to_string()
        } else {
            ok = false;
            String::new()
        }
    });
    ok.then(|| (out.into_owned(), used))
}

pub fn dockerfile_uses(path: &Path, text: &str) -> Vec<Use> {
    let mut args: HashMap<String, (String, usize)> = HashMap::new();
    let mut stages: BTreeSet<String> = BTreeSet::new();
    let mut seen_from = false;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let mut words = line.split_whitespace();
        match words.next().map(|w| w.to_ascii_uppercase()).as_deref() {
            // Only ARGs before the first FROM can be used in FROM lines.
            Some("ARG") if !seen_from => {
                if let Some(kv) = words.next() {
                    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                    args.insert(k.to_string(), (v.trim_matches(['"', '\'']).to_string(), i + 1));
                }
            }
            Some("FROM") => {
                seen_from = true;
                let rest: Vec<&str> = words.filter(|w| !w.starts_with("--")).collect();
                let Some(raw) = rest.first() else { continue };
                let is_stage = stages.contains(&raw.to_lowercase());
                if rest.len() >= 3 && rest[1].eq_ignore_ascii_case("as") {
                    stages.insert(rest[2].to_lowercase());
                }
                if is_stage || raw.eq_ignore_ascii_case("scratch") {
                    continue;
                }
                if let Some((image, arg)) = substitute(raw, &args) {
                    out.push(Use { file: path.into(), line: i + 1, image, raw: raw.to_string(), arg });
                }
            }
            _ => {}
        }
    }
    out
}

pub fn compose_uses(path: &Path, text: &str) -> Result<Vec<Use>> {
    let v: serde_yaml::Value = serde_yaml::from_str(text)?;
    let lines: Vec<&str> = text.lines().collect();
    let mut from = 0;
    let mut out = Vec::new();
    for (_, svc) in v.get("services").and_then(|s| s.as_mapping()).into_iter().flatten() {
        // Images built locally (build: + image: name) aren't pulled from a registry.
        let Some(raw) = svc.get("image").and_then(|i| i.as_str()) else { continue };
        if svc.get("build").is_some() {
            continue;
        }
        let Some(idx) = (from..lines.len()).find(|&i| lines[i].trim_start().starts_with("image:") && lines[i].contains(raw)) else {
            continue;
        };
        from = idx + 1;
        if let Some((image, _)) = substitute(raw, &HashMap::new()) {
            out.push(Use { file: path.into(), line: idx + 1, image, raw: raw.to_string(), arg: None });
        }
    }
    Ok(out)
}

pub fn uses(files: &Files, notes: &mut Vec<String>) -> Vec<Use> {
    let mut out = Vec::new();
    for p in files.dockerfiles.iter().chain(&files.compose) {
        let Ok(text) = std::fs::read_to_string(p) else { continue };
        if files.dockerfiles.contains(p) {
            out.extend(dockerfile_uses(p, &text));
        } else {
            match compose_uses(p, &text) {
                Ok(u) => out.extend(u),
                Err(e) => notes.push(format!("{}: could not parse compose file: {e}", p.display())),
            }
        }
    }
    out
}

pub struct ImageRef {
    pub registry: String,
    pub repo: String,
    pub tag: Option<String>,
    pub digest: bool,
}

pub fn parse_ref(s: &str) -> ImageRef {
    let (s, digest) = match s.split_once('@') {
        Some((a, _)) => (a, true),
        None => (s, false),
    };
    let (registry, path) = match s.split_once('/') {
        Some((f, r)) if f.contains('.') || f.contains(':') || f == "localhost" => (f.to_string(), r),
        _ => ("docker.io".to_string(), s),
    };
    let (repo, tag) = match path.rsplit_once(':') {
        Some((r, t)) => (r, Some(t.to_string())),
        None => (path, None),
    };
    let repo = if registry == "docker.io" && !repo.contains('/') { format!("library/{repo}") } else { repo.to_string() };
    ImageRef { registry, repo, tag, digest }
}

#[derive(Debug, PartialEq)]
struct Shape {
    prefix: String,
    nums: Vec<u64>,
    suffix: String,
}

fn shape(tag: &str) -> Option<Shape> {
    let c = SHAPE.captures(tag)?;
    Some(Shape {
        prefix: c[1].to_string(),
        nums: c[2].split('.').map(|n| n.parse().unwrap_or(0)).collect(),
        suffix: c.get(3).map(|m| m.as_str().to_string()).unwrap_or_default(),
    })
}

/// Newest tag with the same variant and precision: (newest in the same major, newest overall).
fn newer_tags(tag: &str, tags: &[String]) -> (Option<String>, Option<String>) {
    let Some(cur) = shape(tag) else { return (None, None) };
    let mut same: Option<(Vec<u64>, &String)> = None;
    let mut any: Option<(Vec<u64>, &String)> = None;
    for t in tags {
        let Some(s) = shape(t) else { continue };
        if s.prefix != cur.prefix || s.suffix != cur.suffix || s.nums.len() != cur.nums.len() || s.nums <= cur.nums {
            continue;
        }
        if s.nums[0] == cur.nums[0] && same.as_ref().is_none_or(|(n, _)| s.nums > *n) {
            same = Some((s.nums.clone(), t));
        }
        if any.as_ref().is_none_or(|(n, _)| s.nums > *n) {
            any = Some((s.nums, t));
        }
    }
    let any = any.filter(|(n, _)| n[0] > cur.nums[0]);
    (same.map(|s| s.1.clone()), any.map(|a| a.1.clone()))
}

fn product(repo: &str) -> &str {
    match repo.rsplit('/').next().unwrap_or(repo) {
        "node" => "nodejs",
        "postgres" => "postgresql",
        "mongo" => "mongodb",
        "golang" => "go",
        "httpd" => "apache-http-server",
        p => p,
    }
}

const DEBIAN: &[&str] = &["stretch", "buster", "bullseye", "bookworm", "trixie", "forky"];
const UBUNTU: &[&str] = &["bionic", "focal", "jammy", "noble", "oracular", "plucky", "questing"];

fn cycles(product: &str, cache: &Cache) -> Result<Vec<Value>> {
    let v = cache.fetch(&format!("eol:{product}"), 24 * HOUR, || {
        Ok(net::get_json_opt(&format!("https://endoflife.date/api/{product}.json"))?.unwrap_or(Value::Null))
    })?;
    Ok(v.as_array().cloned().unwrap_or_default())
}

/// EOL finding for the release cycle matching `version` (or a distro codename).
fn eol_finding(
    product: &str,
    version: Option<&str>,
    codename: Option<&str>,
    cache: &Cache,
) -> Result<Option<(String, Severity, String, bool)>> {
    let list = cycles(product, cache)?;
    let cyc = |c: &Value| c["cycle"].as_str().map(String::from).unwrap_or_else(|| c["cycle"].to_string());
    let found = match (version, codename) {
        (Some(v), _) => list.iter().find(|c| cyc(c) == v).or_else(|| {
            list.iter().find(|c| {
                let c = cyc(c);
                v.starts_with(&format!("{c}.")) || c.starts_with(&format!("{v}."))
            })
        }),
        (_, Some(code)) => list.iter().find(|c| c["codename"].as_str().is_some_and(|n| n.to_lowercase().starts_with(code))),
        _ => None,
    };
    let Some(c) = found else { return Ok(None) };
    let label = format!("{product} {}", codename.map(String::from).unwrap_or_else(|| cyc(c)));
    // Minor-level cycles (loki 3.4, rust 1.99) are left by a same-major bump; major-level ones (node 22) aren't.
    let minor = codename.is_none() && cyc(c).contains('.');
    let today = util::today();
    Ok(match &c["eol"] {
        Value::Bool(true) => Some(("eol".into(), Severity::High, format!("{label} is end of life"), minor)),
        Value::String(d) => {
            let Ok(date) = chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d") else { return Ok(None) };
            if date <= today {
                Some(("eol".into(), Severity::High, format!("{label} reached end of life on {d}"), minor))
            } else if (date - today).num_days() <= 90 {
                Some(("eol-soon".into(), Severity::Medium, format!("{label} reaches end of life on {d}"), minor))
            } else {
                None
            }
        }
        _ => None,
    })
}

/// Node releases newer than `version` in the same major that were security releases.
fn node_security(version: &str, cache: &Cache) -> Result<Vec<String>> {
    let idx = cache.fetch("nodejs-index", 24 * HOUR, || net::get_json("https://nodejs.org/dist/index.json"))?;
    Ok(idx
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["security"] == true)
        .filter_map(|r| r["version"].as_str())
        .filter(|v| util::same_major(v, version) && util::ver_gt(v, version))
        .map(String::from)
        .collect())
}

pub struct Ctx<'a> {
    pub cache: &'a Cache,
    pub major: bool,
    pub scanner: Option<&'static str>,
}

type ImgFinding = (String, Severity, String, Option<String>);

fn check_image(image: &str, ctx: &Ctx) -> Result<Vec<ImgFinding>> {
    let r = parse_ref(image);
    let mut out: Vec<ImgFinding> = Vec::new();
    if let Some((sev, msg)) = ctx.scanner.map(|tool| image_scan(tool, image)).transpose()?.flatten() {
        out.push(("image-scan".into(), sev, msg, None));
    }
    if r.digest {
        return Ok(out); // pinned by digest: deliberate, nothing to compare
    }
    let tag = r.tag.as_deref().unwrap_or("latest");
    if tag == "latest" {
        out.push(("unpinned".into(), Severity::Low, "unpinned (:latest); pin a version so updates are deliberate".into(), None));
        return Ok(out);
    }
    let Some(s) = shape(tag) else { return Ok(out) };
    let tags = ctx
        .cache
        .fetch(&format!("tags:{}/{}", r.registry, r.repo), 24 * HOUR, || Ok(Value::from(net::registry_tags(&r.registry, &r.repo)?)));
    let tags: Vec<String> = tags.map(|v| serde_json::from_value(v).unwrap_or_default()).unwrap_or_default();
    let (same_major, newest_major) = newer_tags(tag, &tags);
    let prod = product(&r.repo);
    let version: String = s.nums.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".");

    let mut eols = vec![eol_finding(prod, Some(&version), None, ctx.cache)?];
    for tok in s.suffix.split(['-', '_']) {
        if DEBIAN.contains(&tok) {
            eols.push(eol_finding("debian", None, Some(tok), ctx.cache)?);
        } else if UBUNTU.contains(&tok) {
            eols.push(eol_finding("ubuntu", None, Some(tok), ctx.cache)?);
        } else if let Some(v) = tok.strip_prefix("alpine").filter(|v| !v.is_empty()) {
            eols.push(eol_finding("alpine", Some(v), None, ctx.cache)?);
        }
    }
    for (kind, sev, msg, minor) in eols.into_iter().flatten() {
        let fix = match (minor, ctx.major) {
            (true, _) if same_major.is_some() => same_major.clone(),
            (_, true) => newest_major.clone(),
            _ => None,
        };
        let msg = match (&fix, &newest_major) {
            (None, Some(m)) => format!("{msg}; {m} is available (needs --major)"),
            _ => msg,
        };
        out.push((kind, sev, msg, fix));
    }
    if prod == "nodejs" && s.nums.len() == 3 {
        let sec = node_security(&version, ctx.cache)?;
        if let Some(newest) = sec.first() {
            out.push((
                "node-security".into(),
                Severity::High,
                format!("Node {version} has {} newer security release(s), latest {newest}", sec.len()),
                same_major.clone(),
            ));
        }
    }
    if let Some(t) = &same_major {
        out.push(("newer-patch".into(), Severity::Low, format!("newer tag in the same major: {t}"), Some(t.clone())));
    }
    if let Some(t) = &newest_major {
        out.push(("newer-major".into(), Severity::Low, format!("newer major: {t}"), ctx.major.then(|| t.clone())));
    }
    Ok(out)
}

fn image_scan(tool: &str, image: &str) -> Result<Option<(Severity, String)>> {
    let json = match tool {
        "trivy" => util::run(Path::new("."), "trivy", &["image", "--quiet", "--format", "json", image])?,
        _ => util::run(Path::new("."), "grype", &[image, "-o", "json", "-q"])?,
    };
    let v: Value = serde_json::from_str(&json)?;
    let sevs: Vec<String> = if tool == "trivy" {
        v["Results"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|r| r["Vulnerabilities"].as_array().cloned().unwrap_or_default())
            .filter_map(|x| x["Severity"].as_str().map(String::from))
            .collect()
    } else {
        v["matches"].as_array().into_iter().flatten().filter_map(|m| m["vulnerability"]["severity"].as_str().map(String::from)).collect()
    };
    if sevs.is_empty() {
        return Ok(None);
    }
    let mut counts: Vec<(Severity, usize)> = Vec::new();
    for sev in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
        let n = sevs
            .iter()
            .filter(|s| s.eq_ignore_ascii_case(sev.label()) || (sev == Severity::Medium && s.eq_ignore_ascii_case("moderate")))
            .count();
        if n > 0 {
            counts.push((sev, n));
        }
    }
    let max = counts.first().map(|c| c.0).unwrap_or(Severity::Unknown);
    let detail: Vec<String> = counts.iter().map(|(s, n)| format!("{n} {}", s.label())).collect();
    Ok(Some((max, format!("{} OS package vulnerabilities in the image ({}) via {tool}", sevs.len(), detail.join(", ")))))
}

pub fn scan(root: &Path, files: &Files, ctx: &Ctx, notes: &mut Vec<String>, errors: &mut Vec<String>) -> Vec<DockerFinding> {
    let uses = uses(files, notes);
    let mut images: Vec<&str> = uses.iter().map(|u| u.image.as_str()).collect();
    images.sort();
    images.dedup();
    let checked: HashMap<&str, Vec<ImgFinding>> = images
        .par_iter()
        .filter_map(|img| match check_image(img, ctx) {
            Ok(f) => Some((*img, f)),
            Err(e) => {
                eprintln!("cvescan: {img}: {e}");
                None
            }
        })
        .collect();
    if checked.len() < images.len() {
        errors.push(format!("{} image(s) could not be checked (see stderr)", images.len() - checked.len()));
    }
    let mut out = Vec::new();
    for u in &uses {
        for (kind, severity, message, suggested_tag) in checked.get(u.image.as_str()).into_iter().flatten() {
            out.push(DockerFinding {
                file: util::rel(root, &u.file),
                line: u.line,
                image: u.image.clone(),
                kind: kind.clone(),
                severity: *severity,
                message: message.clone(),
                suggested_tag: suggested_tag.clone(),
            });
        }
    }
    out
}

/// Rewrite the image at file:line to `new_tag`, editing the ARG default if the tag comes from one.
pub fn set_tag(file: &Path, line: usize, new_tag: &str) -> Result<()> {
    let text = std::fs::read_to_string(file)?;
    let name = file.file_name().unwrap().to_string_lossy();
    let all = if crate::discover::is_compose(&name) { compose_uses(file, &text)? } else { dockerfile_uses(file, &text) };
    let Some(u) = all.into_iter().find(|u| u.line == line) else { bail!("no image at {}:{line}", file.display()) };
    let old_tag = parse_ref(&u.image).tag.unwrap_or_default();
    let raw_tag = u.raw.rsplit_once(':').map(|(_, t)| t).unwrap_or("");
    let mut lines: Vec<String> = text.split_inclusive('\n').map(String::from).collect();
    match &u.arg {
        Some((name, arg_line)) if raw_tag.contains('$') => {
            // tag template "${NODE_VERSION}-bookworm" → new ARG value is the part around the fixed text
            let m = VAR.find(raw_tag).unwrap();
            let (pre, suf) = (&raw_tag[..m.start()], &raw_tag[m.end()..]);
            let Some(value) = new_tag.strip_prefix(pre).and_then(|t| t.strip_suffix(suf)) else {
                bail!("{}:{line}: can't express {new_tag} through ARG {name}", file.display())
            };
            let l = &mut lines[arg_line - 1];
            let (head, _) = l.split_once('=').unwrap();
            let nl = if l.ends_with('\n') { "\n" } else { "" };
            *l = format!("{head}={value}{nl}");
        }
        _ => {
            let l = &mut lines[line - 1];
            let from = format!(":{old_tag}");
            if !l.contains(&from) {
                bail!("{}:{line}: tag {old_tag} not found literally", file.display());
            }
            *l = l.replacen(&from, &format!(":{new_tag}"), 1);
        }
    }
    std::fs::write(file, lines.concat())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DF: &str = "ARG NODE_VERSION=22\nFROM node:${NODE_VERSION}-bookworm AS build\nARG LATE=1\nFROM build AS x\nFROM --platform=linux/amd64 node:${NODE_VERSION}-bookworm-slim AS runtime\nFROM scratch\n";

    #[test]
    fn dockerfile_parsing() {
        let u = dockerfile_uses(Path::new("Dockerfile"), DF);
        assert_eq!(u.len(), 2);
        assert_eq!(u[0].image, "node:22-bookworm");
        assert_eq!(u[1].image, "node:22-bookworm-slim");
        assert_eq!(u[1].arg, Some(("NODE_VERSION".into(), 1)));
    }

    #[test]
    fn compose_skips_built_images() {
        let c = "services:\n  db:\n    image: postgres:16\n  app:\n    build: .\n    image: me/app:local\n  cache:\n    image: ${REDIS:-redis:7}\n";
        let u = compose_uses(Path::new("compose.yml"), c).unwrap();
        assert_eq!(u.iter().map(|u| (u.image.as_str(), u.line)).collect::<Vec<_>>(), vec![("postgres:16", 3), ("redis:7", 8)]);
    }

    #[test]
    fn refs_and_tags() {
        let r = parse_ref("lscr.io/linuxserver/prowlarr:latest");
        assert_eq!((r.registry.as_str(), r.repo.as_str(), r.tag.as_deref()), ("lscr.io", "linuxserver/prowlarr", Some("latest")));
        assert_eq!(parse_ref("redis:7").repo, "library/redis");
        assert_eq!(parse_ref("localhost:5000/x").tag, None);
        let tags: Vec<String> = ["22-alpine", "22.1.0-alpine", "24-alpine", "26-alpine", "26-alpine3.20", "27-rc-alpine", "26-bookworm"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(newer_tags("22-alpine", &tags), (None, Some("26-alpine".into())));
        let tags: Vec<String> = ["v3.2.1", "v3.2.9", "v3.10.0", "v4.0.0", "v4.0.0-rc1"].iter().map(|s| s.to_string()).collect();
        assert_eq!(newer_tags("v3.2.1", &tags), (Some("v3.10.0".into()), Some("v4.0.0".into())));
    }

    #[test]
    fn set_tag_edits_arg_or_literal() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("Dockerfile");
        std::fs::write(&p, DF).unwrap();
        set_tag(&p, 5, "26-bookworm-slim").unwrap();
        assert!(std::fs::read_to_string(&p).unwrap().starts_with("ARG NODE_VERSION=26\n"));
        let c = d.path().join("docker-compose.yml");
        std::fs::write(&c, "services:\n  db:\n    image: postgres:16 # pinned\n").unwrap();
        set_tag(&c, 3, "18").unwrap();
        assert_eq!(std::fs::read_to_string(&c).unwrap(), "services:\n  db:\n    image: postgres:18 # pinned\n");
    }
}
