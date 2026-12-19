use crate::cache::{Cache, HOUR};
use crate::model::Eco;
use crate::{net, util};
use anyhow::Result;
use serde_json::Value;

/// Newest stable version on the package's registry.
pub fn latest(eco: Eco, name: &str, cache: &Cache) -> Result<Option<String>> {
    let v = cache.fetch(&format!("latest:{eco:?}:{name}"), 24 * HOUR, || {
        Ok(match eco {
            Eco::Npm => net::get_json_opt(&format!("https://registry.npmjs.org/{name}/latest"))?
                .and_then(|v| v["version"].as_str().map(Value::from))
                .unwrap_or(Value::Null),
            Eco::Cargo => crates_latest(name)?.map(Value::from).unwrap_or(Value::Null),
            Eco::Composer => net::get_json_opt(&format!("https://repo.packagist.org/p2/{name}.json"))?
                .and_then(|v| {
                    v["packages"][name]
                        .as_array()?
                        .iter()
                        .filter_map(|p| p["version"].as_str())
                        .find(|s| util::parse_ver(s).is_some_and(|v| v.pre.is_empty()))
                        .map(|s| Value::from(s.trim_start_matches('v')))
                })
                .unwrap_or(Value::Null),
            Eco::Docker => Value::Null,
        })
    })?;
    Ok(v.as_str().map(String::from))
}

/// From the crates.io sparse index, which has no per-request rate limit unlike the web API.
fn crates_latest(name: &str) -> Result<Option<String>> {
    let n = name.to_lowercase();
    let path = match n.len() {
        1 => format!("1/{n}"),
        2 => format!("2/{n}"),
        3 => format!("3/{}/{n}", &n[..1]),
        _ => format!("{}/{}/{n}", &n[..2], &n[2..4]),
    };
    let Some(text) = net::get_text_opt(&format!("https://index.crates.io/{path}"))? else { return Ok(None) };
    Ok(text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["yanked"] != true)
        .filter_map(|v| util::parse_ver(v["vers"].as_str()?))
        .filter(|v| v.pre.is_empty())
        .max()
        .map(|v| v.to_string()))
}

/// Every published stable version with its publish time (yanked crates excluded).
pub fn releases(eco: Eco, name: &str, cache: &Cache) -> Result<Vec<(String, chrono::DateTime<chrono::Utc>)>> {
    let v = cache.fetch(&format!("releases:{eco:?}:{name}"), 24 * HOUR, || {
        let mut out = serde_json::Map::new();
        match eco {
            Eco::Npm => {
                // Full metadata (the abbreviated form has no dates); only the version→time map is cached.
                let doc = net::get_json_opt(&format!("https://registry.npmjs.org/{}", name.replace('/', "%2f")))?.unwrap_or(Value::Null);
                for (ver, t) in doc["time"].as_object().into_iter().flatten() {
                    if doc["versions"].get(ver).is_some() {
                        out.insert(ver.clone(), t.clone());
                    }
                }
            }
            Eco::Cargo => {
                let mut url = format!("https://crates.io/api/v1/crates/{name}/versions?per_page=100");
                loop {
                    let Some(doc) = net::get_json_opt(&url)? else { break };
                    for r in doc["versions"].as_array().into_iter().flatten().filter(|r| r["yanked"] != true) {
                        if let Some(n) = r["num"].as_str() {
                            out.insert(n.to_string(), r["created_at"].clone());
                        }
                    }
                    match doc["meta"]["next_page"].as_str() {
                        Some(q) => url = format!("https://crates.io/api/v1/crates/{name}/versions{q}"),
                        None => break,
                    }
                }
            }
            Eco::Composer => {
                let doc = net::get_json_opt(&format!("https://repo.packagist.org/p2/{name}.json"))?.unwrap_or(Value::Null);
                for p in doc["packages"][name].as_array().into_iter().flatten() {
                    if let Some(n) = p["version"].as_str() {
                        out.insert(n.trim_start_matches('v').to_string(), p["time"].clone());
                    }
                }
            }
            Eco::Docker => {}
        }
        Ok(Value::Object(out))
    })?;
    Ok(v.as_object()
        .into_iter()
        .flatten()
        .filter(|(ver, _)| util::parse_ver(ver).is_some_and(|p| p.pre.is_empty()))
        .filter_map(|(ver, t)| Some((ver.clone(), chrono::DateTime::parse_from_rfc3339(t.as_str()?).ok()?.to_utc())))
        .collect())
}

/// Version to move a vulnerable package to: the newest release at least `min_age` days old that
/// has the fix (same major unless `allow_major`). A critical fix may use a newer release when
/// nothing old enough exists. Err explains why the package is left alone.
pub fn pick_target(
    releases: &[(String, chrono::DateTime<chrono::Utc>)],
    installed: &str,
    fixed: &str,
    critical: bool,
    min_age: u32,
    allow_major: bool,
    now: chrono::DateTime<chrono::Utc>,
) -> std::result::Result<(String, i64), String> {
    let Some(fix) = util::parse_ver(fixed) else { return Err(format!("can't read fixed version {fixed}")) };
    let mut ok: Vec<(semver::Version, &str, i64)> = releases
        .iter()
        .filter_map(|(v, t)| Some((util::parse_ver(v)?, v.as_str(), (now - *t).num_days())))
        .filter(|(p, v, _)| *p >= fix && (allow_major || util::same_major(v, installed)))
        .collect();
    ok.sort();
    if ok.is_empty() {
        return Err(if !allow_major && !util::same_major(fixed, installed) {
            format!("fix {fixed} needs a major bump (--major)")
        } else {
            format!("no published release has fix {fixed}")
        });
    }
    if let Some((_, v, age)) = ok.iter().rev().find(|(_, _, age)| *age >= min_age as i64) {
        return Ok((v.to_string(), *age));
    }
    let (_, v, age) = ok[0];
    if critical {
        Ok((v.to_string(), age))
    } else {
        Err(format!("fix {v} is only {age} day(s) old; waiting until it is {min_age} days old (--min-age)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};

    #[test]
    fn target_respects_min_age_except_critical() {
        let now = Utc::now();
        let r = |v: &str, days: i64| (v.to_string(), now - Duration::days(days));
        let rel = vec![r("1.0.0", 400), r("1.2.0", 30), r("1.2.1", 10), r("1.3.0", 2), r("2.0.0", 20)];
        // newest old-enough release with the fix, same major
        assert_eq!(pick_target(&rel, "1.0.0", "1.2.0", false, 7, false, now), Ok(("1.2.1".into(), 10)));
        assert_eq!(pick_target(&rel, "1.0.0", "1.2.0", false, 0, false, now), Ok(("1.3.0".into(), 2)));
        // fix only in a too-new release: wait, unless critical (then the smallest fixed release)
        assert!(pick_target(&rel, "1.0.0", "1.3.0", false, 7, false, now).unwrap_err().contains("only 2 day"));
        assert_eq!(pick_target(&rel, "1.0.0", "1.3.0", true, 7, false, now), Ok(("1.3.0".into(), 2)));
        // majors
        assert!(pick_target(&rel, "1.0.0", "2.0.0", false, 7, false, now).unwrap_err().contains("--major"));
        assert_eq!(pick_target(&rel, "1.0.0", "2.0.0", false, 7, true, now), Ok(("2.0.0".into(), 20)));
    }
}
