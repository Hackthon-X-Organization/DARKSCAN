# DARKSCAN — User Guide

This guide walks through every page of the application and explains how to
use it effectively.

## Sidebar navigation

The left sidebar has 12 entries:

1. Dashboard
2. New Scan
3. File Explorer
4. Vulnerability Results
5. Dependency Analysis
6. Secret Scanner
7. Scan Comparison
8. Security Reports
9. Scan History
10. Scanner Tools
11. Settings
12. About DARKSCAN

Click **Collapse** at the bottom of the sidebar to hide it and gain screen
real estate; click **Expand** to bring it back.

## 1. Dashboard

The dashboard is your landing page. It shows:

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

## 3. File Explorer

Browse the project as a tree. Click any file to display its contents in a
read-only viewer with line numbers. If the file has findings (from the
currently loaded scan), the affected lines are highlighted in yellow.

**Open in Editor** opens the selected file in your preferred editor
(configured in Settings, or auto-detected: VS Code, Geany, vim, …).

DARKSCAN never executes any file you click.

## 4. Vulnerability Results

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

## 5. Dependency Analysis

Lists every dependency finding (vulnerable, outdated, deprecated or
unpinned). Columns: package, installed version, vulnerable range, fixed
version, severity, CVE, source (`darkscan-local-advisory` or `osv-online`).

## 6. Secret Scanner

Lists every detected secret. The **masked value** column shows the
masked form (e.g. `sk-****…****cdef`). The raw value is NEVER stored or
displayed. Action buttons let you mark a finding as false positive /
accepted risk / reopen.

## 7. Scan Comparison

Pick a **baseline** scan and a **current** scan from two dropdowns. Click
**Compare** to see:

- Side-by-side metrics table: baseline score vs current score, score
  change, new / fixed / remaining findings, new / removed dependencies,
  severity changes, confidence changes.
- A detailed diff view listing every new and fixed finding with location
  and severity.

Numbers come from the real SQLite records; nothing is invented.

## 8. Security Reports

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

## 9. Scan History

Searchable list of every past scan. Per row: project, path, finished
timestamp, duration, score, total findings, profile. Action buttons:

- **Open in Results** — load the scan in the Vulnerability Results page.
- **Compare** — go to Scan Comparison with this scan preselected.
- **Export JSON** — save the scan record + findings as a JSON file.
- **Delete** — remove the scan and its findings. Source project files are
  NEVER touched.

## 10. Scanner Tools

Lists the six supported external tools (Bandit, Semgrep, Ruff, ESLint,
Gitleaks, OSV-Scanner) with their install status, version, install path
and an install hint. **Detect Tools** re-runs the detection.

DARKSCAN will never install these tools for you.

## 11. Settings

Every persisted setting is editable:

- Scanning: default profile, worker processes, scan timeout, max file
  size, follow symlinks, excluded dirs/extensions.
- Network: enable/disable internet-based checks (OSV online lookup). Off
  by default — DARKSCAN is offline-first.
- Output & Paths: database, report dir, log dir, log verbosity.
- Notifications: notify on scan complete / on critical findings.
- Editor: preferred code editor for the "Open in Editor" button.

**Save Settings** persists to the database and applies them to the next
scan. **Reset to Defaults** clears everything (the app exits to make the
reset visible everywhere).

## 12. About DARKSCAN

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
