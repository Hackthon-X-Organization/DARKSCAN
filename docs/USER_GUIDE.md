# DARKSCAN — User Guide

This guide walks through every page of the application and explains how to
use it effectively.

## Sidebar navigation

The left sidebar has 20 entries organized in sections (it scrolls on small
windows):

1. Dashboard
2. Scanner (was "New Scan")
3. Code Security (the former Vulnerability Results page)
4. Vulnerability Intelligence
5. Dependency Security (was "Dependency Analysis")
6. Secrets Scanner (was "Secret Scanner")
7. API Security
8. Web Security (DAST)
9. Attack Surface
10. Container Security
11. Cloud Security
12. AI Security Assistant
13. Scan History
14. Scan Comparison
15. Reports (was "Security Reports")
16. Compliance
17. Settings
18. About DARKSCAN
19. File Explorer
20. Scanner Tools

Click **Collapse** at the bottom of the sidebar to hide it and gain screen
real estate; click **Expand** to bring it back.

## Top navigation bar

- **Global search** (Ctrl+K) — find scans by project name, path or scan ID
  and jump straight into the results.
- **Notifications** — a feed of the most recent application events (scan
  lifecycle, settings changes, history maintenance).
- **Theme** (Ctrl+T) — switch between the dark and light theme; the choice
  persists across restarts. Switching never interrupts a running scan.
- **Settings** — jump to the Settings page.
- **Version badge** and the live **scan status** indicator.
- **Workspace** — the most recently scanned project.

## 1. Dashboard

The dashboard is your landing page. All statistics come from the real
application database — there are no demo values. It shows:

- **Statistics cards**: total scans, files discovered, files analyzed, and
  per-severity counts (critical / high / medium / low / informational).
- **Severity distribution pie chart**.
- **Recent scan scores bar chart** (last 10 scans).
- **Recent scans table**: project name, date, duration, findings, score,
  status.

The four quick-action buttons start a scan immediately:

- **Quick Scan** — opens a folder picker then runs the Quick profile.
- **Standard Scan** — same with the Standard profile.
- **Deep Scan** — same with the Deep profile.
- **Start New Scan** — switches to the New Scan page where you can configure
  exclusions before starting.
- **View All Reports** — switches to the Security Reports page.

All statistics come from the SQLite database; there is no fake data.

## 2. New Scan

1. **Browse** for a project folder (or paste the path manually).
2. Pick a **scan profile**:
   - **Quick**: file discovery + basic static analysis + bug detection +
     basic secret scanning. Best for a first look.
   - **Standard**: everything in Quick plus full vulnerability detection,
     dependency analysis, OWASP mapping, and any installed external scanners.
   - **Deep**: everything in Standard plus extended rule sets, Docker/IaC
     checks and duplicate-code detection. Slower. Does NOT provide a
     complete security guarantee.
3. The **Engines enabled for this profile** panel lists exactly which
   engines will run, with ✔/✖ markers.
4. Adjust **Exclusions**: comma-separated directory names and file
   extensions, and the maximum file size.
5. Click **Start Scan**.

While the scan runs you can see live:

- Files discovered / analyzed / skipped / failed
- Current file
- Current engine
- Elapsed time
- Phase (file_discovery, static_analysis, …, scoring, done)

**Pause** cancels the current scan safely (true pause is not supported
because partial results can be inconsistent). **Cancel** stops the scan and
discards partial results.

When the scan finishes, DARKSCAN automatically switches to the
Vulnerability Results page for that scan and refreshes the dashboard.

## 19. File Explorer

Browse the project as a tree. Click any file to display its contents in a
read-only viewer with line numbers. If the file has findings (from the
currently loaded scan), the affected lines are highlighted in yellow.

**Open in Editor** opens the selected file in your preferred editor
(configured in Settings, or auto-detected: VS Code, Geany, vim, …).

DARKSCAN never executes any file you click.

## 3. Code Security

The most powerful page. Top section is a filter bar:

- Free-text **search** over title, file, description.
- **Severity**, **confidence**, **status**, **scanner**, **language**,
  **file**, **CWE**, **OWASP** filters (populated from the loaded scan's
  actual findings).

Below the filter bar: a sortable table of findings. Click a row to see the
full detail panel on the right with:

- Title, severity (color-coded), confidence, scanner, status
- File path:line number
- Description
- Technical explanation
- Potential impact
- Code snippet (with line markers)
- Remediation
- CWE identifier + description
- OWASP category
- CVE identifier (when one exists; otherwise "Not assigned")
- References (links to CWE / advisories)
- Comment (if any)

Action buttons let you mark a finding as **False Positive**, **Accepted
Risk**, **Fixed**, or **Reopen**. Every status change is recorded in an
audit trail.

## 4. Vulnerability Intelligence

Exploitability context for the dependency findings of a scan: advisory
severity, CISA KEV status, EPSS probability and code reachability. The
lookup box queries OSV.dev by CVE/GHSA identifier — it requires the
internet-checks setting and never invents data it could not fetch.

- **Analyze reachability** re-checks the scan's project for real
  import/require statements of each vulnerable package.

## 7. API Security

Static assessment of OpenAPI / Swagger / GraphQL definitions:

- Point it at a spec file or a directory (it discovers openapi.json,
  swagger.json, *.openapi.yaml, *.graphql, …).
- Optional "Fetch URL spec…" downloads a live OpenAPI document (read-only
  GET) for review.
- Findings: missing securitySchemes / global security, plain-HTTP server
  URLs, sensitive fields in response schemas, missing rate-limit
  documentation, GraphQL fields without @auth. Everything is
  contract-level and labeled as indicators — runtime behavior is NOT
  verified by static analysis.

## 8. Web Security (DAST)

Authorized dynamic assessment of a live target:

1. Enter the target URL and tick **"I am authorized to test this target"**
   — the scan refuses to start otherwise.
2. Passive checks always run: security headers (HSTS, CSP, X-Content-Type-
   Options, frame guards, referrer/permissions policy), cookie flags, CORS
   wildcard, technology disclosure, plain HTTP, directory listing,
   exposed dotfiles.
3. **Active probes** are strictly opt-in and benign: a reflection marker
   (no script injection) and a single-quote error fingerprint (no data
   extraction, no exploitation).
4. Rate limit, request timeout and request cap are configurable; the scan
   can be cancelled at any moment (in-flight requests finish, no new ones
   start). TLS is assessed via the certificate (expiry, protocol).

## 9. Attack Surface

Passive external assessment of an AUTHORIZED domain: DNS records (A/AAAA,
MX/NS/TXT/CAA when `dig` is installed), TLS certificate state (expiry,
protocol, SAN list), technology fingerprints, header misconfiguration and
optional certificate-transparency subdomain discovery (crt.sh, opt-in).

- **Export Snapshot…** saves the inventory as JSON; **Compare Snapshots…**
  diffs two snapshots to surface new/removed subdomains and address
  changes (asset change tracking).

## 10. Container Security

Static analysis of Dockerfiles and docker-compose files: unpinned/latest
base images, pipe-to-shell build steps, credentials in ENV/ARG (values are
masked), missing USER, apt cache leftovers, privileged services, host
namespace sharing, docker.sock mounts, cap-add ALL.

- **Trivy scan** runs a full image vulnerability scan when Trivy is
  installed (optional; a clear "unavailable" state otherwise).
- **Syft SBOM** exports the image package inventory with Syft (optional).

## 11. Cloud Security

Static analysis of Infrastructure-as-Code: Terraform (open security groups,
public S3 ACLs, wildcard IAM actions, unencrypted RDS/EBS, IMDSv1,
hardcoded provider keys — masked), Kubernetes manifests (privileged
containers, host namespaces, runAsUser 0, hostPath, missing limits,
unpinned images) and CloudFormation (wildcard IAM statements).

- **Checkov** and **Kubescape** buttons run those tools when installed
  (optional integrations with graceful "unavailable" states).

## 12. AI Security Assistant

Offline-first analysis of a scan:

- **Executive summary** — deterministic overview of counts, categories and
  the score.
- **Remediation plan** — steps ordered by risk priority, each with root
  cause, recommended fix and the full workflow
  DETECT → ANALYZE → RECOMMEND → REVIEW → APPLY WITH APPROVAL → TEST →
  RESCAN. Nothing is applied automatically.
- **Correlate findings** — most-affected files and weaknesses flagged by
  multiple engines (higher confidence).
- **Classify evidence** — five-level verification
  (confirmed by deterministic evidence / strongly supported / potential /
  likely false positive / insufficient evidence) with rationale.
- **Remote AI explanation** — only when a provider is configured in
  Settings; asks for approval per request, masks secrets before sending,
  and never auto-applies suggestions.

## 16. Compliance

Maps a scan onto security frameworks: OWASP Top 10:2021, OWASP ASVS 4.0,
CWE Top 25 (2023), NIST SSDF, PCI DSS v4.0, ISO/IEC 27001:2022 Annex A and
CIS Benchmark selections (Docker/Kubernetes). Shows mapped controls,
coverage, gaps (unmapped findings are counted, never hidden) and carries
the honest disclaimer that automated mapping is NOT certification.

## 5. Dependency Security

Lists every dependency finding (vulnerable, outdated, deprecated or
unpinned). Columns: package, installed version, vulnerable range, fixed
version, severity, CVE, source (`darkscan-local-advisory` or `osv-online`).

## 6. Secrets Scanner

Lists every detected secret. The **masked value** column shows the
masked form (e.g. `sk-****…****cdef`). The raw value is NEVER stored or
displayed. Action buttons let you mark a finding as false positive /
accepted risk / reopen.

## 14. Scan Comparison

Pick a **baseline** scan and a **current** scan from two dropdowns. Click
**Compare** to see:

- Side-by-side metrics table: baseline score vs current score, score
  change, new / fixed / remaining findings, new / removed dependencies,
  severity changes, confidence changes.
- A detailed diff view listing every new and fixed finding with location
  and severity.

Numbers come from the real SQLite records; nothing is invented.

## 15. Reports

Pick a scan, pick the output directory, tick the formats you want (PDF,
HTML, JSON, SARIF), click **Generate Report(s)**. The report paths are
persisted back to the scan record so you can find them later.

The PDF includes:

- Branded cover page
- Table of contents
- Executive summary with statistics
- Security score and methodology
- Scanner status
- OWASP and CWE summary tables
- Detailed findings (sorted by severity)
- Remediation recommendations
- Scan limitations & disclaimer
- Page numbers and generation timestamp on every page

The SARIF output is compatible with GitHub Code Scanning, Azure DevOps and
any SARIF 2.1.0 consumer.

## 13. Scan History

History management with its own dashboard (total / successful / failed /
cancelled scans, average duration, historical security score).

**Table columns**: project, path, scan ID, date & time, duration, profile,
score, total findings, critical, high and status (successful / failed /
cancelled). Sort by clicking a header; filter with:

- Search (project, path, scan ID)
- Project, profile, status, severity floor, score filter
- Date range (from / to)

**Row actions**: Open Results, Compare, Export JSON (multi-select aware)
and **Delete Selected Scans** (explicit confirmation).

**CLEAR ALL HISTORY** (red button):

1. Shows exactly how many scan records will be deleted.
2. Offers an optional JSON backup of the complete history.
3. Confirms that the operation is irreversible.
4. Deletes scans, findings and triage decisions in ONE database
   transaction; on any failure it rolls back and nothing is lost.
5. Refreshes the history page, dashboard and comparison views.

What is deleted: scan records, findings, triage decisions. What is NEVER
touched: source projects, generated reports, application settings, logs and
user-defined rules.

**Clear Older Than…** deletes scans finished before a chosen date (same
backup + transactional guarantees).

## 19. Scanner Tools

Lists the supported external tools with their install status, version,
install path and an install hint: Bandit, Semgrep, Ruff, ESLint, Gitleaks,
OSV-Scanner — plus the optional assessment tools used by the dedicated
pages: **Trivy** (container images), **Syft** (SBOM), **Checkov** /
**Kubescape** / **Prowler** (IaC & cloud). **Detect Tools** re-runs the
detection.

DARKSCAN will never install these tools for you, and every optional
integration degrades gracefully to a clear "unavailable" state.

## 17. Settings

Every persisted setting is editable:

- **Appearance**: dark/light theme selector (applied instantly and
  persisted; Ctrl+T toggles anywhere).
- Scanning: default profile, worker processes, scan timeout, max file
  size, follow symlinks, excluded dirs/extensions, **incremental scans**
  (re-analyze only changed files; deep scans always stay full).
- **Detection Rules**: opens the rule manager — enable/disable built-in
  rules (persisted and honored by the engines), create validated custom
  regex rules, and import Semgrep packs (pattern-regex rules are converted;
  metavariable packs are reported as needing the Semgrep binary instead of
  being faked).
- Network: enable/disable internet-based checks (OSV online lookup, KEV /
  EPSS enrichment, CVE lookup). Off by default — DARKSCAN is offline-first.
- AI Assistance (optional, off): provider URL + API-key env var; every
  remote request needs explicit approval and is secret-masked.
- Output & Paths: database, report dir, log dir, log verbosity.
- Notifications: notify on scan complete / on critical findings.
- Editor: preferred code editor for the "Open in Editor" button.

**Save Settings** persists to the database and applies them immediately
(including the theme). **Reset to Defaults** clears everything (the app
exits to make the reset visible everywhere).

## 18. About DARKSCAN

Version, license, overview, security score methodology, and the
disclaimer that DARKSCAN is a heuristic risk indicator, not a guarantee
of security.

## Tips

- Press the notification bell in the top bar to see the last notification.
- The activity log at the bottom of every page records everything that
  happens during your session.
- The status bar at the bottom shows the current DB path, default profile
  and DARKSCAN version.
- All scans are persisted — if the app crashes, your data is safe in
  SQLite. Restart and go to Scan History.

---

## Language analysis levels

DARKSCAN applies different analysis depths per language. The feature list in
the About page and reports never overstates what is actually implemented:

| Language | Analysis level | Engines |
| --- | --- | --- |
| Python | **Full AST analysis + taint analysis** | `static_analysis` (ast/tokenize), `taint_analysis` (source-to-sink data flow, sanitizers, basic interprocedural), regex rules, bug detection, secret scanning |
| JavaScript / TypeScript | Regex-based heuristic scanning | vulnerability rules (XSS, eval, exec interpolation, child_process), bug rules, secret scanning |
| PHP / Java / Go | Regex-based heuristic scanning | language-specific vulnerability rules (SQL injection, shell functions, ObjectInputStream, `sh -c`), secret scanning |
| C / C++ / Ruby / Rust | Regex-based heuristic scanning + secret scanning | generic bug/secret rules |
| YAML / JSON / XML / config / Dockerfile | Configuration checks | debug flags, CORS, Dockerfile rules, secret/entropy scanning |
| Git repositories | History scanning (optional, deep profile) | deleted-secret detection via `git log -p` |

The taint engine reports how it traced each flow (source label, origin line,
same-function or interprocedural path) in the finding's technical
explanation.

## New in 1.0.1

- **Risk priority (P1–P5)** — shown in Vulnerability Results, the reports and
  the finding detail pane. It is a triage tier computed from severity,
  confidence, exploitability class and credential exposure; when internet
  checks are enabled, CISA KEV status and EPSS probability are included. Any
  missing intelligence is listed explicitly in the detail pane. It is NOT a
  CVSS score.
- **Rule ID column and search** — the results table has a Rule ID column, and
  the search box matches rule IDs, CWEs and scanner names too.
- **Explain (local AI)** — offline, deterministic explanation of the selected
  finding (what it is, the realistic attack scenario, remediation practice).
  Nothing is sent anywhere. A remote AI provider can be configured in
  Settings but stays disabled until you provide a URL, an API-key environment
  variable AND approve each individual request; payloads are secret-masked
  and suggestions are never auto-applied.
- **Dashboard remediation cards** — "Open (latest scan)" and "Triaged (latest
  scan)" show how many findings of your most recent scan are still open
  versus marked false positive / accepted risk / fixed.
- **Engine status in the activity log** — after each scan every engine
  reports `ok (N findings)`, `disabled` or `error: reason`.
- **Scan comparison shows moved findings** — an issue that only changed its
  line number is listed as "moved" instead of a new + fixed pair.
- **Secret page additions** — committed `.env` files, private key files
  (`id_rsa`, `*.pem`, …) and secrets found in git history (deep profile) now
  appear alongside provider-pattern findings. All values stay masked.
