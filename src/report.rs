use crate::model::*;
use serde_json::json;
use std::fmt::Write;
use std::io::IsTerminal;

pub enum Format {
    Table,
    Json,
    Markdown,
    Sarif,
}

fn color(sev: Severity, s: &str) -> String {
    if !std::io::stdout().is_terminal() || std::env::var_os("NO_COLOR").is_some() {
        return s.to_string();
    }
    let code = match sev {
        Severity::Critical => "1;35",
        Severity::High => "1;31",
        Severity::Medium => "33",
        Severity::Low => "36",
        Severity::Unknown => "37",
    };
    format!("\x1b[{code}m{s}\x1b[0m")
}

fn cve(v: &VulnFinding) -> String {
    match v.aliases.iter().find(|a| a.starts_with("CVE-")) {
        Some(c) => format!("{} ({c})", v.id),
        None => v.id.clone(),
    }
}

pub fn summary(reps: &[ProjectReport]) -> String {
    let all: Vec<&VulnFinding> = reps.iter().flat_map(|r| &r.vulns).collect();
    let mut counts = Vec::new();
    for s in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Unknown] {
        let n = all.iter().filter(|v| v.severity == s).count();
        if n > 0 {
            counts.push(format!("{n} {}", s.label()));
        }
    }
    let fixable = all.iter().filter(|v| v.fixed_in.is_some()).count();
    let docker = reps.iter().flat_map(|r| &r.docker).filter(|d| d.is_security()).count();
    let outdated: usize = reps.iter().map(|r| r.outdated.len()).sum();
    let mut s = format!(
        "{} vulnerabilities{} in {} project(s), {fixable} with a fix available; {docker} Docker issue(s)",
        all.len(),
        if counts.is_empty() { String::new() } else { format!(" ({})", counts.join(", ")) },
        reps.len()
    );
    if outdated > 0 {
        s += &format!("; {outdated} outdated package(s)");
    }
    s
}

pub fn render(reps: &[ProjectReport], fmt: Format) -> String {
    match fmt {
        Format::Json => serde_json::to_string_pretty(&json!({ "projects": reps, "summary": summary(reps) })).unwrap(),
        Format::Table => table(reps),
        Format::Markdown => markdown(reps),
        Format::Sarif => sarif(reps),
    }
}

fn table(reps: &[ProjectReport]) -> String {
    let mut o = String::new();
    for r in reps {
        let empty = r.vulns.is_empty() && r.docker.is_empty() && r.outdated.is_empty();
        let _ = writeln!(o, "\n== {} ({})", r.name, r.path.display());
        if r.files_checked == 0 {
            let _ = writeln!(o, "  nothing to check: no lockfiles or Docker files found");
        } else if empty {
            let _ = writeln!(o, "  no issues found");
        }
        for v in &r.vulns {
            let fix = v.fixed_in.as_deref().map(|f| format!("fix: {f}")).unwrap_or_else(|| "no fix yet".into());
            let _ = writeln!(
                o,
                "  {} {}@{}  {}  {}{}  [{}]\n  {:<13}{}",
                color(v.severity, &format!("{:<13}", v.severity.label())),
                v.package,
                v.version,
                cve(v),
                fix,
                if v.direct { "" } else { " (transitive)" },
                v.lockfile,
                "",
                v.summary
            );
        }
        for d in &r.docker {
            let _ = writeln!(o, "  {} {}:{}  {}  {}", color(d.severity, &format!("{:<13}", d.kind)), d.file, d.line, d.image, d.message);
        }
        for p in &r.outdated {
            let _ = writeln!(o, "  {:<13} {}  {} -> {}  [{}]", "outdated", p.package, p.current, p.latest, p.lockfile);
        }
        for n in &r.notes {
            let _ = writeln!(o, "  note: {n}");
        }
        for e in &r.errors {
            let _ = writeln!(o, "  error: {e}");
        }
        if let Some(pr) = &r.pr {
            let _ = writeln!(o, "  pr: {pr}");
        }
    }
    let _ = writeln!(o, "\n{}", summary(reps));
    o
}

pub fn markdown(reps: &[ProjectReport]) -> String {
    let mut o = format!("# cvescan report\n\n{}\n", summary(reps));
    for r in reps {
        let _ = writeln!(o, "\n## {}\n", r.name);
        if !r.vulns.is_empty() {
            o += "| Severity | Package | Version | Advisory | Fixed in | Lockfile |\n|---|---|---|---|---|---|\n";
            for v in &r.vulns {
                let _ = writeln!(
                    o,
                    "| {} | {} | {} | {} | {} | {} |",
                    v.severity.label(),
                    v.package,
                    v.version,
                    cve(v),
                    v.fixed_in.as_deref().unwrap_or("-"),
                    v.lockfile
                );
            }
        }
        for d in &r.docker {
            let _ = writeln!(o, "- **{}** `{}` ({}:{}): {}", d.kind, d.image, d.file, d.line, d.message);
        }
        for p in &r.outdated {
            let _ = writeln!(o, "- outdated: `{}` {} → {}", p.package, p.current, p.latest);
        }
        for n in r.notes.iter().chain(&r.errors) {
            let _ = writeln!(o, "- _{n}_");
        }
    }
    o
}

fn sarif(reps: &[ProjectReport]) -> String {
    let level = |s: Severity| match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Unknown => "warning",
        Severity::Low => "note",
    };
    let loc = |file: String, line: usize| json!([{"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line.max(1)}}}]);
    let mut results = Vec::new();
    for r in reps {
        let base = r.path.display().to_string();
        for v in &r.vulns {
            results.push(json!({
                "ruleId": v.id, "level": level(v.severity),
                "message": {"text": format!("{}@{}: {} {}", v.package, v.version, v.summary,
                    v.fixed_in.as_ref().map(|f| format!("(fixed in {f})")).unwrap_or_default())},
                "locations": loc(format!("{base}/{}", v.lockfile), 1),
            }));
        }
        for d in r.docker.iter().filter(|d| d.is_security()) {
            results.push(json!({
                "ruleId": format!("docker-{}", d.kind), "level": level(d.severity),
                "message": {"text": format!("{}: {}", d.image, d.message)},
                "locations": loc(format!("{base}/{}", d.file), d.line),
            }));
        }
    }
    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "cvescan", "version": env!("CARGO_PKG_VERSION")}}, "results": results}]
    }))
    .unwrap()
}

/// Any shown security finding at or above `min` (unknown severity counts).
pub fn fails(reps: &[ProjectReport], min: Severity) -> bool {
    reps.iter()
        .flat_map(|r| r.vulns.iter().map(|v| v.severity).chain(r.docker.iter().filter(|d| d.is_security()).map(|d| d.severity)))
        .any(|s| s.passes(Some(min)))
}
