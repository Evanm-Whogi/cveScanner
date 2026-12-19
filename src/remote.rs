//! Scanning a GitHub repo by URL: shallow-clone it into a temp folder that is deleted afterwards.
use crate::util;
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
pub struct Repo {
    pub owner: String,
    pub name: String,
    pub branch: Option<String>,
}

/// github.com/owner/repo in https, ssh or scheme-less form, optionally with /tree/<branch>.
pub fn parse(s: &str) -> Option<Repo> {
    let rest = ["https://github.com/", "http://github.com/", "git@github.com:", "ssh://git@github.com/", "github.com/"]
        .iter()
        .find_map(|p| s.strip_prefix(p))?;
    let mut parts = rest.trim_end_matches('/').splitn(4, '/');
    let owner = parts.next().filter(|o| !o.is_empty())?.to_string();
    let name = parts.next()?.trim_end_matches(".git").to_string();
    if name.is_empty() {
        return None;
    }
    let branch = match (parts.next(), parts.next()) {
        (Some("tree"), Some(b)) => Some(b.to_string()),
        _ => None,
    };
    Some(Repo { owner, name, branch })
}

/// Temp clone, removed on drop.
pub struct Clone {
    tmp: PathBuf,
    pub path: PathBuf,
}

impl Drop for Clone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

pub fn clone(r: &Repo) -> Result<Clone> {
    let tmp = std::env::temp_dir().join(format!("cvescan-clone-{}", std::process::id()));
    let path = tmp.join(&r.name);
    std::fs::create_dir_all(&tmp)?;
    let c = Clone { tmp, path };
    let slug = format!("{}/{}", r.owner, r.name);
    let dest = c.path.to_string_lossy().into_owned();
    let mut git_args = vec!["--depth", "1", "--quiet"];
    if let Some(b) = &r.branch {
        git_args.extend(["--branch", b]);
    }
    eprintln!("cvescan: cloning {slug}...");
    // gh uses your login, so private repos work; plain git covers public ones without gh.
    let res = if util::has_cmd("gh") {
        let mut a = vec!["repo", "clone", &slug, &dest, "--"];
        a.extend(&git_args);
        util::run(Path::new("."), "gh", &a)
    } else {
        let url = format!("https://github.com/{slug}.git");
        let mut a = vec!["clone"];
        a.extend(&git_args);
        a.extend([url.as_str(), dest.as_str()]);
        util::run(Path::new("."), "git", &a)
    };
    if let Err(e) = res {
        bail!("could not clone {slug}: {e}");
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_urls() {
        let r = |o: &str, n: &str, b: Option<&str>| Some(Repo { owner: o.into(), name: n.into(), branch: b.map(String::from) });
        assert_eq!(parse("https://github.com/acme/app"), r("acme", "app", None));
        assert_eq!(parse("https://github.com/acme/app.git/"), r("acme", "app", None));
        assert_eq!(parse("git@github.com:acme/app.git"), r("acme", "app", None));
        assert_eq!(parse("github.com/acme/app/tree/feature/x"), r("acme", "app", Some("feature/x")));
        assert_eq!(parse("https://github.com/acme/app/pull/3"), r("acme", "app", None));
        assert_eq!(parse("https://github.com/acme"), None);
        assert_eq!(parse("/home/me/app"), None);
        assert_eq!(parse("https://gitlab.com/acme/app"), None);
    }
}
