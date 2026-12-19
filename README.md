# cvescan

**Find vulnerable and outdated dependencies across all your projects, then fix them in a reviewable pull request.**

`cvescan` reads your lockfiles and Docker files, checks every package version against [OSV.dev](https://osv.dev), and tells you what's vulnerable, what's out of date and which container base images are end of life. When you're ready, it can apply the fixes itself, safely: it won't touch your working copy, runs no install scripts and never installs a release younger than a week, unless the fix is critical.

```text
$ cvescan -r ~/projects --severity high

== web-app (/home/me/projects/web-app)
  critical      next@16.3.6  GHSA-2464-fhr4-w9xw  fix: 16.4.1  [pnpm-lock.yaml]
                Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used
  high          undici@6.21.3  GHSA-f269-vfmq-vjvj (CVE-2026-1528)  fix: 6.24.0 (transitive)  [pnpm-lock.yaml]
                Undici: Malicious WebSocket 64-bit length overflows parser and crashes the client

== api (/home/me/projects/api)
  eol           Dockerfile:5  rust:1.99-slim-trixie  rust 1.99 reached end of life on 2026-11-12

2 vulnerabilities (1 critical, 1 high) in 2 project(s), 2 with a fix available; 1 Docker issue(s)
```

## Features

- **Many ecosystems in one pass:** npm, pnpm, yarn (v1 and Berry), Cargo, Composer, plus Dockerfiles and Compose files. Direct and transitive dependencies are both checked.
- **One request for all advisories:** a single OSV batch query covers every ecosystem, with severities from GitHub's ratings or computed from CVSS v3.
- **Docker runtimes:** end-of-life base images (Node, Debian, Alpine, Postgres, Redis, Rust, Grafana, … via [endoflife.date](https://endoflife.date)), missed Node security releases, unpinned `:latest` tags and newer tags in the same major. Optionally, OS-package scans with trivy or grype.
- **Scan anything:** one folder, a folder of projects (`-r`), or a GitHub URL (cloned temporarily, private repos included).
- **Fixes you can trust:** exact versions, a release-age cooldown, no install scripts, `package.json` and lockfile kept in sync.
- **Pull requests:** `--pr` fixes in a throwaway checkout, runs safety checks (allowlisted files, secret scan, registry hosts) and opens or updates one PR per repo.
- **Automation-friendly:** JSON, Markdown and SARIF output, `--fail-on` exit codes, `--since-last` to show only new findings, and an offline cache.

## Install

Download a prebuilt binary for Linux, macOS or Windows from [Releases](https://github.com/Evanm-Whogi/cveScanner/releases), unpack it and put `cvescan` on your `PATH`.

Or build from source (requires Rust 1.85+, edition 2024):

```sh
git clone https://github.com/Evanm-Whogi/cveScanner && cd cveScanner
cargo install --path .
```

Optional tools it uses when present:

| Tool | Used for |
|---|---|
| `npm` / `pnpm` | `--fix` / `--pr` on JavaScript projects |
| `cargo` | `--fix` / `--pr` on Rust projects |
| `composer` | `--fix` / `--pr` on PHP projects (scanning works without it) |
| `gh` (logged in) | `--pr`, and cloning private repos by URL |
| `gitleaks` | secret scan before every push (a built-in regex check is used otherwise) |
| `trivy` or `grype` | `--image-scan` |

## Usage

```sh
cvescan                                   # the current folder
cvescan ~/projects/app                    # one project
cvescan -r ~/projects                     # every subfolder is a project
cvescan https://github.com/owner/repo     # a GitHub repo (also /tree/<branch>, git@github.com:…)

cvescan -r ~/projects --severity high     # only high and critical
cvescan . --outdated                      # also outdated packages and image tags
cvescan . --only npm,docker               # limit ecosystems (or --skip cargo)
cvescan . --markdown > report.md          # or --json, --sarif
```

Scanning never changes anything. It only reads files and writes to a cache in `~/.cache/cvescan`.

### Fixing

```sh
cvescan . --fix                           # update vulnerable deps in place
cvescan . --severity critical --fix       # only what passes the filter gets fixed
cvescan . --fix --major                   # allow major-version bumps
```

What a fix does:

- **Picks an exact target** for each vulnerable package: the newest release that contains the fix, stays in the current major (unless `--major`) and is at least `--min-age` days old.
- **npm:** `npm update --before=<cutoff>` for in-range updates, `npm install name@target` for direct dependencies, and `overrides` for dependencies of dependencies.
- **pnpm:** `pnpm.overrides` with exact versions, then `pnpm install --lockfile-only`.
- **Cargo:** `cargo update -p name@ver --precise target`.
- **Composer:** `composer update --with name:target --no-install`.
- **Docker:** bumps the tag in the Dockerfile or Compose file. A tag set through an `ARG` default gets the `ARG` edited.
- **Records the new minimum in `package.json`** (`"^1.4.10"` → `"^1.7.30"`) and re-syncs the lockfile so `npm ci` and `pnpm install --frozen-lockfile` keep working.
- **Never runs install scripts** and never touches `node_modules` or `vendor`.

Fixes that need a major bump are left alone (and reported) unless you pass `--major`. Yarn lockfiles are scanned but not fixed.

### Release cooldown (`--min-age`, default 7 days)

Supply-chain attacks usually ship as a brand-new release of a popular package and get pulled within days. cvescan won't move you onto a release younger than `--min-age` days:

- Non-critical fixes only in a too-new release are skipped with a note, e.g. `fix 6.6.13 is only 3 day(s) old; waiting until it is 7 days old`.
- **Critical** fixes are applied anyway, using the oldest release that has the fix, with a note.
- `--min-age 0` turns the cooldown off.

Overrides are written as exact versions, so the resolver can't drift to a newer release. Remove them once the parent packages catch up. pnpm enforces the cooldown for newly added sub-dependencies itself from 10.16 on.

### Pull requests

```sh
cvescan . --pr --dry-run                  # run everything, print the exact diff, push nothing
cvescan . --pr                            # commit, push, open a PR
cvescan . --pr --test                     # run the project's tests first; a failure means no PR
cvescan https://github.com/owner/repo --pr
```

How `--pr` works:

1. It checks out `origin/<default branch>` in a temporary detached worktree, so your checkout, branch and uncommitted changes are never touched.
2. It applies the fixes there and re-scans.
3. It runs the pre-push checks below. Any failure means nothing is committed.
4. It commits, pushes `cvescan/fix-<date>` and opens a PR listing what was fixed and what still isn't.
5. If a `cvescan/*` PR is already open, it adds to that branch instead and rewrites the description to cover everything fixed relative to the default branch.

Repos without a remote, or where you lack push access, get a report only.

**Pre-push checks:**

- Only files cvescan changed are staged, by explicit path. Only lockfiles, manifests and the Docker files it edited are allowed; any other modified file aborts.
- Blocked filenames are never committed: `.env*`, `*.pem`, `*.key`, `id_rsa*`, `*.p12`, `credentials*`, `.npmrc`, `.pypirc`, `auth.json`.
- The staged diff is scanned for secrets with `gitleaks`, or with built-in patterns (AWS, GitHub, npm, Stripe and Slack tokens, private keys, URLs with passwords).
- It aborts if a lockfile starts resolving packages from a new registry host, or contains a URL with credentials.
- It aborts if more than half of a lockfile changed, which looks like a full rewrite rather than targeted fixes. Review it with `--dry-run`, then pass `--allow-large-diff`.

> GitHub keeps a PR's branch after merge unless the repo has *Settings → General → Automatically delete head branches* enabled.

## Configuration

`~/.config/cvescan/config.toml` applies everywhere. A project's `.cvescan.toml` overrides it, and command-line flags override both. Unknown keys are rejected, so typos don't pass silently.

```toml
ignore = ["GHSA-xxxx-xxxx-xxxx", "CVE-2024-0001"]   # advisory ids or aliases to hide
exclude = ["legacy/", "examples/"]                 # path prefixes inside the project
severity = "medium"                                # minimum severity shown (and fixed)
fail_on = "high"                                   # exit 1 at or above this
only = ["npm", "docker"]                           # or skip = ["composer"]
outdated = true
direct_only = false
min_age = 7                                        # release cooldown for fixes, in days
```

## Automation

Exit codes: `0` ok, `1` a finding at or above `--fail-on`, `2` something couldn't be checked (unparseable lockfile, OSV or registry unreachable).

Daily cron job that only reports new findings:

```sh
0 8 * * *  cvescan -r ~/projects --since-last --fail-on high --markdown > ~/cvescan-today.md
```

GitHub Actions with code scanning:

```yaml
- run: cargo install --git https://github.com/<you>/cvescan
- run: cvescan . --sarif > cvescan.sarif || true
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: cvescan.sarif }
```

## How severity works

- Severity comes from the advisory's GitHub rating when there is one, otherwise from its CVSS v3 score.
- Advisories with neither show as **unknown** and pass every `--severity` threshold, because they can't be proven harmless.
- `--severity` filters vulnerabilities and Docker security findings. `--outdated` lists (outdated packages and newer image tags) have no severity and are always shown in full.

## Limitations

- **Outdated packages:** `--outdated` checks direct dependencies only, since checking every transitive one would mean thousands of registry lookups.
- **Docker runtimes** are checked through endoflife.date and Node's security-release list, not a CVE database. Use `--image-scan` for the OS packages inside an image.
- **CVSS v4-only advisories** show as `unknown`.
- **Yarn** projects are scanned but not fixed.
- **Other ecosystems** (pip, Go, Maven/Gradle) aren't supported yet. A project with only those shows "nothing to check".
- **Stale temp folders** from an interrupted run are cleaned up at the next start on Linux.

## Development

```sh
cargo test       # unit tests: parsers, CVSS, version picking, Docker tag edits, pre-push checks
cargo clippy
```

The code is small and flat. `scan.rs` drives a scan, `fix.rs` applies fixes, `pr.rs` and `sanity.rs` handle pull requests, and each data source has its own module (`osv.rs`, `outdated.rs`, `docker.rs`, `lockfiles.rs`).
