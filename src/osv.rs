use crate::cache::{Cache, FOREVER, HOUR};
use crate::model::{Eco, Severity};
use crate::{net, util};
use anyhow::Result;
use rayon::prelude::*;
use serde_json::{Value, json};
use std::collections::HashMap;

pub type PkgKey = (Eco, String, String);

#[derive(Clone, Debug)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    pub fixed_in: Option<String>,
}

/// Advisories for each package version. Uses one OSV querybatch call for everything not cached.
/// Advisories per package version, plus warnings about what could not be checked.
pub type Checked = (HashMap<PkgKey, Vec<Advisory>>, Vec<String>);

pub fn check(pkgs: &[PkgKey], cache: &Cache) -> Result<Checked> {
    let mut warnings = Vec::new();
    let mut ids: HashMap<PkgKey, Vec<(String, String)>> = HashMap::new();
    let mut todo: Vec<&PkgKey> = Vec::new();
    for p in pkgs {
        match cache.get(&qkey(p), 12 * HOUR) {
            Some(v) => {
                ids.insert(p.clone(), serde_json::from_value(v).unwrap_or_default());
            }
            None => todo.push(p),
        }
    }
    if cache.offline && !todo.is_empty() {
        warnings.push(format!("offline: {} package versions have no cached advisory data and were not checked", todo.len()));
        todo.clear();
    }
    for chunk in todo.chunks(1000) {
        let queries: Vec<Value> =
            chunk.iter().map(|(e, n, v)| json!({"package": {"name": n, "ecosystem": e.osv()}, "version": v})).collect();
        let resp = net::post_json("https://api.osv.dev/v1/querybatch", &json!({ "queries": queries }))?;
        let results = resp["results"].as_array().cloned().unwrap_or_default();
        for (p, r) in chunk.iter().zip(results) {
            // shortcut: ignores next_page_token, which OSV only sets past 1000 advisories for one version.
            let list: Vec<(String, String)> = r["vulns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| Some((v["id"].as_str()?.to_string(), v["modified"].as_str().unwrap_or("").to_string())))
                .collect();
            cache.put(&qkey(p), &json!(list));
            ids.insert((*p).clone(), list);
        }
    }

    let mut unique: Vec<(String, String)> = ids.values().flatten().cloned().collect();
    unique.sort();
    unique.dedup();
    let details: HashMap<String, Value> = unique
        .par_iter()
        .filter_map(|(id, modified)| {
            // Keyed by modified time, so a cached advisory is refetched only when OSV changes it.
            let v = cache.fetch(&format!("osvv:{id}:{modified}"), FOREVER, || net::get_json(&format!("https://api.osv.dev/v1/vulns/{id}")));
            v.ok().map(|v| (id.clone(), v))
        })
        .collect();
    let missing = unique.len() - details.len();
    if missing > 0 {
        warnings.push(format!("{missing} advisories could not be fetched; listed by id only"));
    }

    let out = ids
        .into_iter()
        .map(|(p, list)| {
            let advs = list
                .into_iter()
                .map(|(id, _)| match details.get(&id) {
                    Some(v) => advisory(v, &p),
                    None => Advisory { id, aliases: vec![], summary: String::new(), severity: Severity::Unknown, fixed_in: None },
                })
                .collect();
            (p, advs)
        })
        .collect();
    Ok((out, warnings))
}

fn qkey((e, n, v): &PkgKey) -> String {
    format!("osvq:{}:{n}:{v}", e.osv())
}

pub fn advisory(v: &Value, (eco, name, version): &PkgKey) -> Advisory {
    let mut fixed: Vec<&str> = Vec::new();
    for a in v["affected"].as_array().into_iter().flatten() {
        if a["package"]["ecosystem"].as_str() != Some(eco.osv()) || a["package"]["name"].as_str() != Some(name) {
            continue;
        }
        for r in a["ranges"].as_array().into_iter().flatten().filter(|r| r["type"] != "GIT") {
            fixed.extend(r["events"].as_array().into_iter().flatten().filter_map(|e| e["fixed"].as_str()));
        }
    }
    let fixed_in =
        fixed.into_iter().filter(|f| util::ver_gt(f, version)).min_by(|a, b| util::parse_ver(a).cmp(&util::parse_ver(b))).map(String::from);
    Advisory {
        id: v["id"].as_str().unwrap_or("?").to_string(),
        aliases: v["aliases"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(String::from)).collect(),
        summary: v["summary"].as_str().or(v["details"].as_str()).unwrap_or("").lines().next().unwrap_or("").to_string(),
        severity: severity(v),
        fixed_in,
    }
}

fn severity(v: &Value) -> Severity {
    let word = |s: &str| match s.to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        _ => None,
    };
    if let Some(s) = v["database_specific"]["severity"].as_str().and_then(word) {
        return s;
    }
    for s in v["severity"].as_array().into_iter().flatten() {
        if let Some(score) = s["score"].as_str().filter(|_| s["type"] == "CVSS_V3").and_then(cvss3) {
            return from_score(score);
        }
    }
    // shortcut: CVSS v4-only advisories stay Unknown (shown at every threshold); add a v4 calculator if that gets noisy.
    for a in v["affected"].as_array().into_iter().flatten() {
        if let Some(s) = a["ecosystem_specific"]["severity"].as_str().and_then(word) {
            return s;
        }
        if a["database_specific"]["informational"].is_string() {
            return Severity::Low; // RustSec "unmaintained"/"unsound" notices
        }
    }
    Severity::Unknown
}

fn from_score(s: f64) -> Severity {
    match s {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        s if s > 0.0 => Severity::Low,
        _ => Severity::Unknown,
    }
}

/// CVSS v3.x base score from a vector string.
pub fn cvss3(vector: &str) -> Option<f64> {
    let m: HashMap<&str, &str> = vector.split('/').filter_map(|p| p.split_once(':')).collect();
    let changed = *m.get("S")? == "C";
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| match m.get(k).copied() {
        Some("H") => Some(0.56),
        Some("L") => Some(0.22),
        Some("N") => Some(0.0),
        _ => None,
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02f64).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let expl = 8.22 * av * ac * pr * ui;
    let raw = if changed { 1.08 * (impact + expl) } else { impact + expl };
    let roundup = |x: f64| ((x * 100000.0).round() / 10000.0).ceil() / 10.0;
    Some(roundup(raw.min(10.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss_scores() {
        assert_eq!(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"), Some(5.3));
        assert_eq!(cvss3("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N"), Some(6.4));
    }

    #[test]
    fn picks_lowest_fix_above_installed() {
        let v = json!({"id":"GHSA-x","aliases":["CVE-1"],"summary":"bad","database_specific":{"severity":"HIGH"},
            "affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[
                {"introduced":"0"},{"fixed":"3.10.2"},{"introduced":"4.0.0"},{"fixed":"4.17.21"}]}]},
                {"package":{"ecosystem":"npm","name":"other"},"ranges":[{"type":"SEMVER","events":[{"fixed":"4.17.16"}]}]}]});
        let a = advisory(&v, &(Eco::Npm, "lodash".into(), "4.17.15".into()));
        assert_eq!(a.fixed_in.as_deref(), Some("4.17.21"));
        assert_eq!(a.severity, Severity::High);
    }
}
