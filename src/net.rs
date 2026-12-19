use anyhow::{Context, Result, anyhow};
use serde_json::Value;
use std::sync::LazyLock;
use std::time::Duration;

static AGENT: LazyLock<ureq::Agent> = LazyLock::new(|| {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).user_agent(concat!("cvescan/", env!("CARGO_PKG_VERSION"))).build()
});

pub fn get_json(url: &str) -> Result<Value> {
    AGENT.get(url).call()?.into_json().with_context(|| format!("bad JSON from {url}"))
}

/// GET returning None on 404.
pub fn get_json_opt(url: &str) -> Result<Option<Value>> {
    match AGENT.get(url).call() {
        Ok(r) => Ok(Some(r.into_json()?)),
        Err(ureq::Error::Status(404, _)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn get_text_opt(url: &str) -> Result<Option<String>> {
    match AGENT.get(url).call() {
        Ok(r) => Ok(Some(r.into_string()?)),
        Err(ureq::Error::Status(404, _)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn post_json(url: &str, body: &Value) -> Result<Value> {
    Ok(AGENT.post(url).send_json(body)?.into_json()?)
}

/// All tags of an image via the OCI distribution API, with anonymous bearer auth.
pub fn registry_tags(registry: &str, repo: &str) -> Result<Vec<String>> {
    let host = match registry {
        "docker.io" => "registry-1.docker.io",
        "lscr.io" => "ghcr.io", // lscr.io proxies ghcr.io
        h => h,
    };
    let mut url = format!("https://{host}/v2/{repo}/tags/list?n=10000");
    let mut token: Option<String> = None;
    let mut tags = Vec::new();
    loop {
        let mut req = AGENT.get(&url);
        if let Some(t) = &token {
            req = req.set("Authorization", &format!("Bearer {t}"));
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(401, r)) if token.is_none() => {
                token = Some(bearer_token(r.header("www-authenticate").unwrap_or_default())?);
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let next = resp.header("link").and_then(|l| {
            let p = l.split_once('<')?.1.split_once('>')?.0;
            Some(if p.starts_with("http") { p.to_string() } else { format!("https://{host}{p}") })
        });
        let v: Value = resp.into_json()?;
        tags.extend(v["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(String::from)));
        match next {
            Some(n) => url = n,
            None => return Ok(tags),
        }
    }
}

fn bearer_token(header: &str) -> Result<String> {
    // Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:x:pull"
    let field = |k: &str| header.split_once(&format!("{k}=\"")).and_then(|(_, r)| r.split_once('"')).map(|(v, _)| v.to_string());
    let realm = field("realm").ok_or_else(|| anyhow!("registry wants auth we can't do: {header}"))?;
    let mut url = format!("{realm}?");
    for k in ["service", "scope"] {
        if let Some(v) = field(k) {
            url.push_str(&format!("{k}={v}&"));
        }
    }
    let v = get_json(&url)?;
    v["token"].as_str().or(v["access_token"].as_str()).map(String::from).ok_or_else(|| anyhow!("no token from {realm}"))
}
