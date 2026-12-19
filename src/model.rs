use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Eco {
    Npm,
    Cargo,
    Composer,
    Docker,
}

impl Eco {
    pub fn osv(self) -> &'static str {
        match self {
            Eco::Npm => "npm",
            Eco::Cargo => "crates.io",
            Eco::Composer => "Packagist",
            Eco::Docker => "",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[value(skip)]
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Unknown severity is always shown: we can't prove it is below the threshold.
    pub fn passes(self, min: Option<Severity>) -> bool {
        self == Severity::Unknown || min.is_none_or(|m| self >= m)
    }
    pub fn label(self) -> &'static str {
        match self {
            Severity::Unknown => "unknown",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    PackageLock,
    Pnpm,
    Yarn,
    Cargo,
    Composer,
}

impl LockKind {
    pub fn eco(self) -> Eco {
        match self {
            LockKind::PackageLock | LockKind::Pnpm | LockKind::Yarn => Eco::Npm,
            LockKind::Cargo => Eco::Cargo,
            LockKind::Composer => Eco::Composer,
        }
    }
    pub fn from_name(name: &str) -> Option<LockKind> {
        Some(match name {
            "package-lock.json" => LockKind::PackageLock,
            "pnpm-lock.yaml" => LockKind::Pnpm,
            "yarn.lock" => LockKind::Yarn,
            "Cargo.lock" => LockKind::Cargo,
            "composer.lock" => LockKind::Composer,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Package {
    pub eco: Eco,
    pub name: String,
    pub version: String,
    pub lockfile: PathBuf,
    pub direct: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct VulnFinding {
    pub ecosystem: Eco,
    pub package: String,
    pub version: String,
    pub direct: bool,
    pub lockfile: String,
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    pub fixed_in: Option<String>,
}

impl VulnFinding {
    pub fn key(&self) -> String {
        format!("{}|{}|{}|{}", self.lockfile, self.package, self.version, self.id)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Outdated {
    pub ecosystem: Eco,
    pub package: String,
    pub current: String,
    pub latest: String,
    pub lockfile: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DockerFinding {
    pub file: String,
    pub line: usize,
    pub image: String,
    /// eol, eol-soon, node-security, unpinned, image-scan, newer-patch, newer-major
    pub kind: String,
    pub severity: Severity,
    pub message: String,
    /// Tag that would resolve this finding, if one exists.
    pub suggested_tag: Option<String>,
}

impl DockerFinding {
    pub fn is_security(&self) -> bool {
        !self.kind.starts_with("newer")
    }
    pub fn key(&self) -> String {
        format!("{}|{}|{}|{}", self.file, self.image, self.kind, self.message)
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ProjectReport {
    pub name: String,
    pub path: PathBuf,
    pub vulns: Vec<VulnFinding>,
    pub outdated: Vec<Outdated>,
    pub docker: Vec<DockerFinding>,
    /// Lockfiles and Docker files scanned; 0 means there was nothing to check.
    pub files_checked: usize,
    pub notes: Vec<String>,
    pub errors: Vec<String>,
    pub pr: Option<String>,
}
