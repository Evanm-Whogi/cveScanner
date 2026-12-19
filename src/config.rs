use crate::model::{Eco, Severity};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

/// ~/.config/cvescan/config.toml, overridden by <project>/.cvescan.toml, overridden by flags.
#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Advisory ids (GHSA/CVE/RUSTSEC...) to hide.
    pub ignore: Vec<String>,
    /// Paths relative to the project to skip, e.g. "legacy/".
    pub exclude: Vec<String>,
    pub severity: Option<Severity>,
    pub fail_on: Option<Severity>,
    pub only: Vec<Eco>,
    pub skip: Vec<Eco>,
    pub outdated: Option<bool>,
    pub direct_only: Option<bool>,
    pub min_age: Option<u32>,
}

pub fn load(path: &Path) -> Result<Config> {
    match std::fs::read_to_string(path) {
        Ok(t) => toml::from_str(&t).with_context(|| format!("bad config {}", path.display())),
        Err(_) => Ok(Config::default()),
    }
}

pub fn global() -> Result<Config> {
    match dirs::config_dir() {
        Some(d) => load(&d.join("cvescan/config.toml")),
        None => Ok(Config::default()),
    }
}

impl Config {
    pub fn merge(&self, over: Config) -> Config {
        let pick = |a: &Vec<Eco>, b: Vec<Eco>| if b.is_empty() { a.clone() } else { b };
        Config {
            ignore: self.ignore.iter().cloned().chain(over.ignore).collect(),
            exclude: self.exclude.iter().cloned().chain(over.exclude).collect(),
            severity: over.severity.or(self.severity),
            fail_on: over.fail_on.or(self.fail_on),
            only: pick(&self.only, over.only),
            skip: pick(&self.skip, over.skip),
            outdated: over.outdated.or(self.outdated),
            direct_only: over.direct_only.or(self.direct_only),
            min_age: over.min_age.or(self.min_age),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn merges_and_rejects_typos() {
        let g: Config = toml::from_str("ignore=[\"A\"]\nseverity=\"high\"").unwrap();
        let p: Config = toml::from_str("ignore=[\"B\"]\nonly=[\"npm\"]").unwrap();
        let m = g.merge(p);
        assert_eq!(m.ignore, vec!["A", "B"]);
        assert_eq!(m.severity, Some(Severity::High));
        assert_eq!(m.only, vec![Eco::Npm]);
        assert!(toml::from_str::<Config>("ignroe=[]").is_err());
    }
}
