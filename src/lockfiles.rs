use crate::model::{Eco, LockKind};
use anyhow::Result;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// (name, version) of every registry package in a lockfile, transitive ones included.
pub fn parse(kind: LockKind, path: &Path) -> Result<Vec<(String, String)>> {
    let text = std::fs::read_to_string(path)?;
    let mut out = match kind {
        LockKind::PackageLock => npm_lock(&text)?,
        LockKind::Pnpm => pnpm_lock(&text)?,
        LockKind::Yarn => yarn_lock(&text),
        LockKind::Cargo => cargo_lock(&text)?,
        LockKind::Composer => composer_lock(&text)?,
    };
    out.retain(|(_, v)| v.starts_with(|c: char| c.is_ascii_digit()));
    out.sort();
    out.dedup();
    Ok(out)
}

fn npm_lock(text: &str) -> Result<Vec<(String, String)>> {
    let v: Value = serde_json::from_str(text)?;
    let mut out = Vec::new();
    if let Some(pkgs) = v["packages"].as_object() {
        // v2/v3: keys are install paths like "node_modules/a/node_modules/@s/b"
        for (k, p) in pkgs {
            let Some(i) = k.rfind("node_modules/") else { continue };
            if p["link"].as_bool() == Some(true) {
                continue;
            }
            let name = p["name"].as_str().unwrap_or(&k[i + 13..]);
            if let Some(ver) = p["version"].as_str() {
                out.push((name.to_string(), ver.to_string()));
            }
        }
    } else if let Some(deps) = v["dependencies"].as_object() {
        fn walk(deps: &serde_json::Map<String, Value>, out: &mut Vec<(String, String)>) {
            for (name, d) in deps {
                if let Some(ver) = d["version"].as_str() {
                    out.push((name.clone(), ver.to_string()));
                }
                if let Some(sub) = d["dependencies"].as_object() {
                    walk(sub, out);
                }
            }
        }
        walk(deps, &mut out);
    }
    Ok(out)
}

fn pnpm_lock(text: &str) -> Result<Vec<(String, String)>> {
    let v: serde_yaml::Value = serde_yaml::from_str(text)?;
    let v5 = v.get("lockfileVersion").map(|l| yaml_str(l).starts_with('5')).unwrap_or(false);
    let mut out = Vec::new();
    for section in ["packages", "snapshots"] {
        if let Some(m) = v.get(section).and_then(|s| s.as_mapping()) {
            out.extend(m.keys().filter_map(|k| pnpm_key(k.as_str()?, v5)));
        }
    }
    Ok(out)
}

fn yaml_str(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// "/@s/n@1.0.0(peer@2)" (v6), "@s/n@1.0.0" (v9), "/@s/n/1.0.0_peer@2" (v5)
fn pnpm_key(k: &str, v5: bool) -> Option<(String, String)> {
    let k = k.trim_start_matches('/');
    let k = k.split('(').next()?;
    if v5 {
        let (name, ver) = k.rsplit_once('/')?;
        return Some((name.into(), ver.split('_').next()?.into()));
    }
    let at = k.get(1..)?.rfind('@')? + 1;
    Some((k[..at].into(), k[at + 1..].into()))
}

fn yarn_lock(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with([' ', '#']) && line.ends_with(':') {
            let first = line.trim_end_matches(':').split(", ").next().unwrap_or("").trim_matches('"');
            cur = first.get(1..).and_then(|r| r.find('@')).map(|i| first[..i + 1].to_string());
            if first.contains("@workspace:") || first.contains("@patch:") || first.starts_with("__metadata") {
                cur = None;
            }
        } else if let (Some(name), Some(rest)) = (&cur, line.trim().strip_prefix("version")) {
            let ver = rest.trim_start_matches(':').trim().trim_matches('"');
            out.push((name.clone(), ver.to_string()));
            cur = None;
        }
    }
    out
}

fn cargo_lock(text: &str) -> Result<Vec<(String, String)>> {
    #[derive(serde::Deserialize)]
    struct Lock {
        #[serde(default)]
        package: Vec<Pkg>,
    }
    #[derive(serde::Deserialize)]
    struct Pkg {
        name: String,
        version: String,
        source: Option<String>,
    }
    let lock: Lock = toml::from_str(text)?;
    // Only crates.io packages: path and git deps have no advisories to match.
    Ok(lock
        .package
        .into_iter()
        .filter(|p| p.source.as_deref().is_some_and(|s| s.starts_with("registry+") || s.starts_with("sparse+")))
        .map(|p| (p.name, p.version))
        .collect())
}

fn composer_lock(text: &str) -> Result<Vec<(String, String)>> {
    let v: Value = serde_json::from_str(text)?;
    Ok(["packages", "packages-dev"]
        .iter()
        .flat_map(|s| v[*s].as_array().cloned().unwrap_or_default())
        .filter_map(|p| Some((p["name"].as_str()?.to_string(), p["version"].as_str()?.trim_start_matches('v').to_string())))
        .collect())
}

/// Declared (direct) dependency names per ecosystem, with the manifests that declare them.
pub type Direct = HashMap<Eco, BTreeMap<String, Vec<PathBuf>>>;

pub fn direct_names(manifests: &[PathBuf]) -> Direct {
    let mut out: Direct = HashMap::new();
    for m in manifests {
        let Ok(text) = std::fs::read_to_string(m) else { continue };
        let file = m.file_name().unwrap().to_string_lossy();
        let (eco, names): (Eco, Vec<String>) = match file.as_ref() {
            "package.json" => {
                let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
                let names = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
                    .iter()
                    .flat_map(|s| v[*s].as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default())
                    .collect();
                (Eco::Npm, names)
            }
            "composer.json" => {
                let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
                let names = ["require", "require-dev"]
                    .iter()
                    .flat_map(|s| v[*s].as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default())
                    .filter(|n| n.contains('/'))
                    .collect();
                (Eco::Composer, names)
            }
            "Cargo.toml" => {
                let Ok(v) = toml::from_str::<toml::Table>(&text) else { continue };
                let mut tables: Vec<&toml::Table> = Vec::new();
                for root in [Some(&v), v.get("workspace").and_then(|w| w.as_table())].into_iter().flatten() {
                    for s in ["dependencies", "dev-dependencies", "build-dependencies"] {
                        tables.extend(root.get(s).and_then(|t| t.as_table()));
                    }
                }
                for t in v.get("target").and_then(|t| t.as_table()).into_iter().flat_map(|t| t.values()) {
                    for s in ["dependencies", "dev-dependencies", "build-dependencies"] {
                        tables.extend(t.get(s).and_then(|t| t.as_table()));
                    }
                }
                let names = tables
                    .into_iter()
                    .flat_map(|t| t.iter())
                    .map(|(k, d)| d.get("package").and_then(|p| p.as_str()).unwrap_or(k).to_string())
                    .collect();
                (Eco::Cargo, names)
            }
            _ => continue,
        };
        for n in names {
            out.entry(eco).or_default().entry(n).or_default().push(m.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_v3_and_v1() {
        let v3 = r#"{"lockfileVersion":3,"packages":{"":{"name":"root"},
            "node_modules/lodash":{"version":"4.17.15"},
            "node_modules/a/node_modules/@s/b":{"version":"1.0.0"},
            "node_modules/alias":{"name":"real","version":"2.0.0"},
            "node_modules/ws-link":{"link":true,"resolved":"packages/x"},
            "packages/x":{"version":"0.0.1"}}}"#;
        assert_eq!(
            npm_lock(v3).unwrap(),
            vec![("lodash".into(), "4.17.15".into()), ("@s/b".into(), "1.0.0".into()), ("real".into(), "2.0.0".into())]
        );
        let v1 = r#"{"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}"#;
        assert_eq!(npm_lock(v1).unwrap().len(), 2);
    }

    #[test]
    fn pnpm_keys() {
        assert_eq!(pnpm_key("/@s/n@1.0.0(react@18.0.0)", false), Some(("@s/n".into(), "1.0.0".into())));
        assert_eq!(pnpm_key("lodash@4.17.21", false), Some(("lodash".into(), "4.17.21".into())));
        assert_eq!(pnpm_key("/@s/n/1.0.0_react@18.0.0", true), Some(("@s/n".into(), "1.0.0".into())));
        let lock = "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: x}\nsnapshots:\n  lodash@4.17.21: {}\n  x@https://codeload.github.com/a: {}\n";
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("pnpm-lock.yaml");
        std::fs::write(&p, lock).unwrap();
        assert_eq!(parse(LockKind::Pnpm, &p).unwrap(), vec![("lodash".into(), "4.17.21".into())]);
    }

    #[test]
    fn yarn_both_formats() {
        let y1 =
            "# yarn\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.2.0\"\n\nlodash@^4.17.0:\n  version \"4.17.15\"\n";
        assert_eq!(yarn_lock(y1), vec![("@babel/core".into(), "7.2.0".into()), ("lodash".into(), "4.17.15".into())]);
        let berry = "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.21\":\n  version: 4.17.21\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n";
        assert_eq!(yarn_lock(berry), vec![("lodash".into(), "4.17.21".into())]);
    }

    #[test]
    fn cargo_and_composer() {
        let c = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"time\"\nversion = \"0.1.40\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(cargo_lock(c).unwrap(), vec![("time".into(), "0.1.40".into())]);
        let p = r#"{"packages":[{"name":"a/b","version":"v1.2.3"}],"packages-dev":[{"name":"c/d","version":"dev-main"}]}"#;
        assert_eq!(composer_lock(p).unwrap().len(), 2); // dev-main dropped later by parse()
    }

    #[test]
    fn direct_from_manifests() {
        let d = tempfile::tempdir().unwrap();
        let pj = d.path().join("package.json");
        let ct = d.path().join("Cargo.toml");
        std::fs::write(&pj, r#"{"dependencies":{"react":"^18"},"devDependencies":{"vitest":"1"}}"#).unwrap();
        std::fs::write(
            &ct,
            "[dependencies]\nserde = \"1\"\nrenamed = { package = \"tokio\", version = \"1\" }\n[workspace.dependencies]\nclap = \"4\"\n",
        )
        .unwrap();
        let m = direct_names(&[pj, ct]);
        assert!(m[&Eco::Npm].contains_key("vitest"));
        assert!(m[&Eco::Cargo].contains_key("tokio") && m[&Eco::Cargo].contains_key("clap"));
    }
}
