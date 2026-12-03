# DARKSCAN

> **DARKSCAN — APPLICATION SECURITY INTELLIGENCE**
> Advanced Code Analysis. Vulnerability Detection. Security Intelligence.

DARKSCAN is a professional, all-in-one application security auditing platform
designed for **Kali Linux**. It scans local source-code directories, analyzes
source files and configuration, detects bugs and security vulnerabilities,
identifies exposed secrets, analyzes dependencies, and produces branded
security reports in PDF, HTML, JSON and SARIF 2.1.0 formats.

DARKSCAN is built on Python 3 + PySide6 with SQLite as its persistence layer
and a modular architecture that cleanly separates the GUI, scanning engines,
vulnerability normalization, database, reporting, configuration, logging and
utilities.

---

## What's new in 1.2.2 (dependency findings round-trip fix)

One persistence bug fix plus clearer empty states — no feature was removed
or rewritten; 275 tests total, all passing.

- **Dependency findings now survive save → load.** `Database.get_findings()`
  rebuilt every row as a plain `Finding`, so reloaded dependency findings
  lost `package`, `installed_version`, `fixed_version`, KEV/EPSS and
  reachability fields, and reloaded secret findings lost `masked_value`.
  The correct subclass is now restored per row (backward compatible with
  older rows; missing fields fall back to dataclass defaults).
- **Honest empty states.** The Dependency Security page now explains when a
  scan legitimately has 0 dependency findings (no manifest package matched a
  known-vulnerable version), and the Vulnerability Intelligence reachability
  dialog explains what dependency findings are and when to expect them —
  replacing the misleading "Select a scan with dependency findings first".
- Note: scanning a fully up-to-date project (e.g. DARKSCAN itself) still
  yields 0 dependency findings — that is a correct clean result, not a
  malfunction. Scan a project with pinned, outdated dependencies to see the
  CVE table.

---

## What's new in 1.2.1 (bug-fix round: attack surface, UI lag, sidebar reopen)

Three targeted fixes — no feature was removed or rewritten; new regression
tests pin every fix (274 tests total, all passing).

- **Attack surface fixed.** Assessing a live domain crashed with
  `not enough values to unpack (expected 2, got 1)`: the TLS certificate
  RDNSequence was mis-unpacked while extracting the subject/issuer
  commonName. `darkscan/scanner/attack_surface.py` now iterates the RDN
  sequence correctly (regression-tested against the real certificate shape
  with mocked sockets).
- **UI lag reduced.** Two hot paths were throttled: scan progress signals
  are now rate-limited to ~10 Hz (previously one queued GUI event per
  analyzed file flooded the main thread on large projects), and the shared
  Activity Log no longer maintains an unbounded undo stack / Python-side
  trim per line (native `maximumBlockCount` trimming instead).
- **Sidebar can be reopened.** The in-panel Collapse button used to vanish
  together with the panel. A slim "▶" rail button now appears at the left
  edge while the panel is collapsed and brings it back on click.

---

## What's new in 1.2.0 (release finalization)

Version unification release on top of the 1.1.1 fix round — no code was
rewritten; every fix from 1.1.1 is included and re-verified.

- Version bumped to **1.2.0** across the package (`darkscan.__version__` is
  the single source of truth; the About page, CLI `--version`, and all four
  report engines derive from it).
- Added `docs/CHANGELOG_v1.2.0.md` documenting the full 1.1.1 → 1.2.0
  change set with test evidence.
- Verified end-to-end: 257 tests passed / 6 skipped; Settings, Dashboard and
  About pages re-rendered off-screen and visually confirmed; self-scan of the
  codebase reports zero critical/high findings (4 remaining medium findings
  are SHA-1 used for non-cryptographic fingerprinting/caching — documented in
  the changelog).

---

## What's new in 1.1.1 (GUI fixes + self-scan quality round)

A bug-fix release on top of 1.1.0 — no feature was removed or rebuilt; 26
new regression tests pin every fix (271 tests total).

**GUI fixes**

- **About DARKSCAN no longer shows "Page failed to load".** The page crashed
  with `QLabel.setTextFormat(1)` (wrong argument type); it now uses
  `Qt.TextFormat.RichText`.
- **Settings page text no longer overlaps.** Every page now lives inside its
  own scroll container, so a page taller than the viewport scrolls instead
  of being compressed (the old behaviour crushed form rows into unreadable,
  overlapping text).
- **Dashboard charts fixed.** Repeated refreshes used to stack duplicate
  Y-axes on every chart (overlapping axis titles); charts are now fully
  rebuilt (series + axes) on each refresh, the score chart always uses the
  full 0–100 domain, the findings chart its own scale, and chart/plot
  backgrounds follow the active theme.

**Self-scan quality (scanner false-positive reduction)**

- The taint engine no longer treats `json.loads()` as a dangerous
  deserialization sink (CWE-502 covers object-instantiating loaders —
  pickle/marshal/unsafe YAML — not data-only JSON parsing).
- `menu.exec(...)` / `dialog.exec()` (Qt methods) are no longer flagged as
  Python `exec()`; the eval/exec rules require a bare global call.
- Matches that START inside a Python string literal or comment are no longer
  reported by the vulnerability and bug engines (documentation strings,
  remediation hints, test data written as strings). URL rules keep their
  string-content matching by design.
- Dependency manifests (requirements.txt, pyproject.toml, Pipfile, ...) are
  no longer AST-parsed as Python source — no more bogus
  STATIC-SYNTAX-ERROR findings.
- `from __future__ import annotations` is never reported as an unused
  import; `__init__.py` re-exports are exempt as well.
- The secret scanner skips already-masked placeholder values (`***` runs) —
  masked strings can never be working credentials.
- The gitleaks integration honours a `.gitleaksignore` file at the scan root
  (gitleaks' own ignore convention) and skips masked placeholders.
- `darkscan/database.py` DDL migration fragments are validated against
  strict identifier/DDL patterns before the statement is assembled, and the
  filtered query builder no longer formats SQL text inline (values were and
  remain fully parameterized).
- `requirements.txt` now pins `Jinja2>=3.1.6` (bundled advisory fix level).
- The DARKSCAN self-scan contains **zero critical/high findings** (was: 1
  critical + 39 high). Remaining self-scan findings are low/informational
  by design: BUG-ASSERT-SIDE-EFFECT style notes in the test suite,
  duplicate-code observations, and four documented SHA-1 usages that are
  non-cryptographic identity hashes (finding fingerprints, SARIF rule keys,
  incremental-scan cache keys) kept for database backward compatibility.

---

## What's new in 1.1.0 (security platform upgrade)

Still an incremental upgrade — every existing feature, profile, report
format, setting, database and test is preserved (143 original tests still
pass; 102 new regression tests were added for the features below).

**New security workspaces (GUI navigation, all real functions):**

- The redesigned application shell has 20 navigation entries (Dashboard,
  Scanner, Code Security, Vulnerability Intelligence, Dependency Security,
  Secrets Scanner, API Security, Web Security (DAST), Attack Surface,
  Container Security, Cloud Security, AI Security Assistant, Scan History,
  Scan Comparison, Reports, Compliance, Settings, About + the long-standing
  File Explorer and Scanner Tools), a scrollable sidebar with sections, a
  top bar with global search (Ctrl+K), a notification feed, a theme toggle,
  a settings shortcut, the application version, the current workspace and
  the live scan status. Keyboard shortcuts: Ctrl+K search, Ctrl+T theme,
  F5 refresh, Ctrl+1…0 direct navigation.
- **Web Security (DAST)**: authorized dynamic assessment of a live target —
  passive-first (security headers, TLS certificate, cookie flags, CORS,
  information exposure, directory listing), with strictly opt-in benign
  active probes (reflection marker, single-quote error fingerprint).
  Rate-limited, request-capped, cancellable, no destructive payloads.
- **API Security**: static analysis of OpenAPI/Swagger and GraphQL
  definitions (missing auth definitions, plain-HTTP servers, sensitive
  response fields, rate-limit documentation, GraphQL @auth coverage).
- **Attack Surface**: passive DNS / TLS / technology fingerprint /
  header-misconfiguration assessment of an AUTHORIZED domain, optional
  certificate-transparency subdomain discovery, snapshot export and
  snapshot comparison for asset change tracking.
- **Container Security**: Dockerfile and docker-compose static checks
  (unpinned images, pipe-to-shell builds, baked-in credentials — masked,
  privileged services, docker.sock mounts, cap-all, missing USER) plus
  OPTIONAL Trivy image scanning and Syft SBOM generation.
- **Cloud Security**: Terraform, Kubernetes and CloudFormation analysis
  (open security groups, public buckets, wildcard IAM, unencrypted storage,
  IMDSv1, hardcoded provider keys — masked, privileged containers,
  hostPath, resource limits) plus OPTIONAL Checkov / Kubescape.
- **Compliance**: maps a scan onto OWASP Top 10:2021, OWASP ASVS 4.0,
  CWE Top 25 (2023), NIST SSDF, PCI DSS v4.0, ISO/IEC 27001:2022 Annex A
  and CIS Benchmark selections — with explicit gaps and the honest
  disclaimer that automated mapping is not certification.

**Core upgrades:**

- **Dark & light themes**: the original stylesheet is now a token template
  with two palettes; dark mode keeps the exact 1.0.x colors. The theme is
  switchable from the top bar (Ctrl+T) or Settings, persists across
  restarts, and re-colors charts, tables, dialogs and the activity log.
- **History management**: history dashboard (total / successful / failed /
  cancelled / average duration / historical score), filterable + sortable
  history table (project, path, scan ID, date, duration, profile, score,
  findings, critical, high, status), **CLEAR ALL HISTORY** (explicit
  confirmation, optional JSON backup, single transaction, rollback on
  failure — source projects, reports, settings, logs and rules are never
  touched), **Clear older than a date**, and **Delete selected scans**.
- **Failed and cancelled scans are recorded** in history (additive
  `status` / `error_message` columns, migration is safe and repeatable on
  existing databases).
- **Advanced dashboard**: real database aggregates only — total scans,
  files analyzed, total vulnerabilities, risk score, open vs resolved
  findings, severity distribution, security-score history, findings trend
  and scanner-engine charts, plus a recent-activity feed.
- **Cross-function / cross-file taint analysis** (Python): functions that
  RETURN source-derived data and functions whose parameters reach sinks are
  summarized project-wide (bounded registry) and correlated across module
  boundaries with MEDIUM confidence, honestly labeled `cross-file` /
  `cross-function`. Sanitizers break flows. Full AST analysis remains
  Python-only; other languages stay regex-based heuristics.
- **Dependency reachability**: vulnerable packages are checked against
  real import/require statements (Python/JS/TS/Go/Java/PHP/Ruby) and
  flagged reachable / not imported / unknown — never guessed.
- **Vulnerability Intelligence page**: per-CVE exploitability context
  (advisory severity, KEV status, EPSS, reachability) plus an opt-in OSV.dev
  lookup by CVE/GHSA identifier. Unavailable intelligence is shown as
  unavailable.
- **AI Security Assistant page**: offline executive summary, prioritized
  remediation plan (DETECT → ANALYZE → RECOMMEND → REVIEW → APPLY WITH
  APPROVAL → TEST → RESCAN), finding correlation and a five-level evidence
  classification (confirmed by deterministic evidence / strongly supported /
  potential / likely false positive / insufficient evidence). Remote AI
  remains strictly opt-in with per-request approval and secret masking.
- **Rules engine**: enumerate built-in rules, disable them via Settings
  (persisted; honored by the bug and vulnerability engines), create
  validated custom regex rules (stored per-user, treated as untrusted
  input, integrity hash shown) and import Semgrep packs — pattern-regex
  rules are converted, metavariable-based packs are NOT faked and are
  reported as needing the optional Semgrep binary.
- **Incremental scanning** (opt-in in Settings): per-file engines
  re-analyze only files whose mtime/size changed since the last successful
  scan of the same project, findings from unchanged files are carried over,
  and cross-file engines always see the full tree. Deep scans stay full.
- **Reports**: JSON and HTML now include a compliance-mapping section and
  the SBOM stays available in all CLI runs; everything remains secret-safe.

---

## What's new in 1.0.1 (advanced security upgrade)

This is an incremental upgrade — all existing features, profiles, reports,
settings and databases are preserved.

**Fixed (verified defects):**

- The OSV integration crashed on every standard/deep scan (`run() got an
  unexpected keyword argument 'online'`); the engine now reports its real
  status instead of a Python TypeError.
- `scan_timeout_seconds` is now a HARD deadline — previously the setting was
  never enforced and a hung engine could run forever.
- Cancelling a scan now terminates active external subprocesses (bandit,
  semgrep, gitleaks, osv-scanner, git, …) instead of leaving them running,
  and the GUI shows a friendly "Scan cancelled" message instead of an empty
  error dialog.
- File counters (`analyzed / skipped / failed`) showed 0 in every scan; they
  are now real, de-duplicated per-file counts.
- Raw secret values could leak into the snippets of findings produced by
  OTHER engines (e.g. a hardcoded password shown verbatim inside a
  vulnerability finding, persisted to SQLite and rendered in PDF/HTML/JSON/
  SARIF). A pipeline-wide masking pass now scrubs every known secret —
  provider matches AND entropy-based matches — from every finding before
  anything is stored or rendered.
- `.env` files were never discovered (Python treats a leading dot as no
  file extension), so committed environment files were silently skipped.
- `dependency_scanner` imported `tomllib` unconditionally, which broke
  Python 3.10 installs (now falls back to `tomli`, as documented).
- External subprocesses now drain their pipes while running, so tools that
  emit very large reports no longer deadlock on a full OS pipe buffer, and
  captured output is capped to bound memory.

**Added:**

- **AST taint analysis for Python** (`taint_analysis` engine, standard +
  deep profiles): source-to-sink data-flow tracking with sanitizer
  recognition, parameterized-query suppression, safe-subprocess-pattern
  suppression and basic interprocedural correlation. Findings carry HIGH or
  MEDIUM confidence depending on the traced path.
- **Git history secret scanning** (`secret_git_history` engine, deep
  profile): deleted secrets are found in `git log -p` history with masked
  values and commit references. Git is optional; the engine degrades
  gracefully when git or the repository is absent.
- **New secret provider rules**: GitLab PAT, Google OAuth client secret,
  Azure storage account key, embedded JWT tokens, PyPI/npm upload tokens,
  Anthropic API keys, Hugging Face tokens, Telegram bot tokens, Slack
  webhook URLs — plus file-level checks for committed `.env` files and
  private key files (`id_rsa`, `*.pem`, …).
- **Risk-priority triage** (P1–P5) computed from severity, confidence,
  exploitability class, credential exposure and — when online checks are
  enabled — CISA KEV status and EPSS probability. Missing intelligence is
  listed explicitly; the priority is NOT a CVSS score and never fabricates
  one.
- **SBOM export** in CycloneDX 1.5 and SPDX 2.3 (offline, from local
  manifests): `--sbom cyclonedx` / `--sbom spdx`.
- **CI/CD security gates**: `--fail-on {critical,high,medium,low,informational}`
  with machine-readable exit codes (0 ok / 3 gate tripped / 4 scan error).
  Example pipelines live in `docs/ci-examples/`.
- **KEV/EPSS enrichment** (optional, offline-first): dependency advisories
  are enriched with CISA Known Exploited status and FIRST EPSS probability,
  cached locally with a 24 h TTL. Everything degrades to "unknown" offline.
- **Move-tolerant scan comparison**: an issue that only changed lines is
  reported as "moved" instead of one new + one fixed pair (context
  fingerprint; the primary fingerprint format is unchanged for DB
  compatibility).
- **Cross-engine consolidation**: the same weakness at the same line
  reported by several engines is grouped into the most informative finding.
- **Optional AI assistance** (off by default): offline local explanations
  for every finding (no network, nothing leaves the machine) plus a strictly
  opt-in remote provider that requires a configured URL, an API-key
  environment variable and per-request approval; payloads are secret-masked
  and suggestions are never auto-applied.
- **More dependency intelligence**: poetry.lock and yarn.lock parsing,
  batched OSV `querybatch` requests, severity from advisory data when
  provided (never invented), fixed-version extraction.
- **Targeted new vulnerability rules**: open redirect, XXE parsing, PHP
  shell functions, JS `exec` with template interpolation, Java
  `ObjectInputStream`, Go `sh -c`; plus false-positive reductions (namespace/
  comment URLs, context-aware insecure-random).

**Improved:**

- Smooth per-engine progress percentages, per-file progress with the current
  file name, per-file error isolation (one corrupted file never aborts a
  scan) and per-engine status reporting in the GUI activity log.
- GUI: Rule ID column and rule/CWE/scanner-aware search in results, risk
  priority in the finding detail, "Explain (local AI)" button, dashboard
  remediation-progress cards (open vs triaged for the latest scan), engine
  status summary after each scan, comparison page shows moved findings.
- Reports: risk-priority distribution, per-finding priority + reasons +
  missing-intelligence notes, rule IDs, dynamic version, limitations section
  including unavailable engines.
- SARIF: stable rule IDs (was: rule titles) and CWE tags on rules.

---

## What it does

- **Static analysis** of Python, JavaScript, TypeScript, Java, C, C++, PHP,
  Go, Ruby, Rust, HTML, CSS, SQL, Shell, YAML, JSON, XML, Dockerfiles and
  configuration files.
- **Bug detection**: syntax errors, unused imports, unreachable code, bare
  excepts, TOCTOU, mktemp, world-writable chmod, debug mode, dangerous
  shell commands and more.
- **Vulnerability detection**: SQL injection, XSS, command injection, path
  traversal, insecure deserialization, SSRF, weak cryptography, hardcoded
  credentials, TLS misconfigurations, Flask debug mode, CORS wildcard, etc.
  Each finding maps to OWASP Top 10 (2021) and CWE where appropriate.
- **Secret scanner**: provider-specific patterns (AWS, GitHub, GitLab,
  Google/GCP, Azure, OpenAI, Anthropic, Slack, Stripe, PyPI, npm, Telegram,
  JWT, PEM/SSH keys, database URLs) plus generic high-entropy detection with
  contextual filtering, committed-dotenv checks and optional git-history
  scanning. All secrets are masked in every output (GUI, logs, reports,
  database).
- **Dependency analysis**: parses `requirements.txt`, `pyproject.toml`,
  `Pipfile`, `poetry.lock`, `package.json`, `package-lock.json`, `yarn.lock`,
  `composer.json`, `composer.lock`, `Gemfile.lock`, `Cargo.toml`, `go.mod`
  and checks them against a curated local advisory database, with optional
  OSV online lookup and optional CISA KEV / EPSS enrichment.
- **External integrations**: Bandit, Semgrep, Ruff, ESLint, Gitleaks and
  OSV-Scanner. Each is detected at runtime and never reported as "passed"
  when it did not actually run.
- **OWASP / CWE / CVE intelligence**: every applicable finding carries its
  CWE and OWASP label; CVE identifiers are only attached when a real
  advisory applies. DARKSCAN never invents CVE identifiers.
- **False-positive management**: findings can be marked as false positive,
  accepted risk, fixed, or reopened; every status change is recorded in an
  audit trail in SQLite.
- **Security scoring**: a transparent, documented 0-100 score with risk
  bands and a per-severity weighting formula. See
  `docs/SCORING_METHODOLOGY.md`.
- **Risk-priority triage**: a P1–P5 tier per finding (severity, confidence,
  exploitability class, KEV/EPSS when available) — a triage aid, not a CVSS
  score.
- **Scan comparison**: pick two scans of the same project to see new, fixed,
  moved and remaining findings, severity changes and the score delta.
- **Reports**: branded PDF (cover, TOC, summary tables, severity charts,
  detailed findings, remediation, page numbers), standalone HTML,
  machine-readable JSON, and SARIF 2.1.0 for code-scanning platforms.
- **Scan history**: SQLite-backed, searchable, filterable, with export,
  safe delete, bulk deletion, date-based cleanup and CLEAR ALL HISTORY
  (deleting history never touches source project files).
- **Dynamic testing (authorized)**: passive-first DAST for live targets,
  static API-contract analysis and passive attack-surface assessment —
  every external assessment requires explicit authorization and is
  rate-limited and cancellable.

## What it does NOT do

- It never executes scanned source code.
- It never uploads source code anywhere without explicit permission.
- It never invents CVE identifiers or vulnerability classifications.
- It never installs external tools without your consent.
- It never displays raw secret values — all secrets are masked.
- It never requires root for normal scanning (and refuses to launch the GUI
  as root).

---

## Quick install (Kali Linux)

```bash
unzip DARKSCAN_KALI_LINUX.zip
cd DARKSCAN
chmod +x install.sh
./install.sh
```

Then launch from the **Kali Linux Applications menu** (Development →
DARKSCAN, or Security → DARKSCAN) or from the terminal:

```bash
darkscan
```

See `docs/INSTALLATION.md` for full installation, troubleshooting and
uninstall instructions.

---

## Running from source (no install)

```bash
cd DARKSCAN
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python run.py
```

Headless / CLI mode (no GUI):

```bash
python run.py --cli /path/to/project --profile standard --report-dir ./reports
```

CLI exit codes: `0` scan completed (gate passed or none configured), `1`
invalid usage/path, `3` security gate tripped (`--fail-on`), `4` scan failed
(pipeline error, timeout or cancellation).

CI/CD examples (GitHub Actions, GitLab CI, Jenkins) live in
`docs/ci-examples/`.

---

## Project layout

```
DARKSCAN/
├── install.sh, uninstall.sh, launch.sh
├── run.py                 # entry point (GUI + CLI)
├── README.md, LICENSE, requirements.txt
├── darkscan/
│   ├── main.py            # MainWindow + bootstrap
│   ├── config.py          # settings, paths, profiles
│   ├── database.py        # SQLite layer
│   ├── models.py          # unified Finding / ScanRecord / masking
│   ├── ai_assist.py       # optional AI assistance (local-first, opt-in remote)
│   ├── gui/               # 20 navigation pages, theme system, styles.qss
│   ├── scanner/           # file discovery, static/bug/vuln/secret/dep
│   │                      #   detection, cross-file taint analysis, git
│   │                      #   history, risk priority, OWASP/CWE mappers,
│   │                      #   scoring, comparison, web DAST, API security,
│   │                      #   attack surface, container & cloud/IaC,
│   │                      #   compliance, rules engine, reachability
│   ├── integrations/      # bandit, semgrep, ruff, eslint, gitleaks, osv,
│   │                      #   enrichment (KEV/EPSS)
│   ├── reports/           # pdf, html, json, sarif, sbom
│   └── utils/             # logger, helpers, tool_checker, workers
├── assets/                # icon.png, logo.png
├── tests/                 # pytest suite + fixtures (245 tests)
└── docs/                  # USER_GUIDE.md, INSTALLATION.md,
                           # SCORING_METHODOLOGY.md, ci-examples/
```

---

## Documentation

- `docs/INSTALLATION.md` — full install/uninstall and troubleshooting.
- `docs/USER_GUIDE.md` — how to use every page of the application.
- `docs/SCORING_METHODOLOGY.md` — how the security score is computed.

## Testing

```bash
pip install -r requirements.txt pytest
pytest tests/ -v
```

## License

MIT — see `LICENSE`.

## Disclaimer

DARKSCAN is a static-analysis tool. It cannot detect runtime-only
vulnerabilities. The security score is a heuristic risk indicator, NOT a
guarantee that the application is secure. Use it as one input among many in
a broader security program. Only scan projects you are authorized to audit.
