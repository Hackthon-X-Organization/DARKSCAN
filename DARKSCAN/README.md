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
- **Secret scanner**: provider-specific patterns (AWS, GitHub, Google,
  OpenAI, Slack, Stripe, JWT, PEM/SSH keys, database URLs) plus generic
  high-entropy detection with contextual filtering. All secrets are masked
  in every output (GUI, logs, reports, database).
- **Dependency analysis**: parses `requirements.txt`, `pyproject.toml`,
  `package.json`, `package-lock.json`, `yarn.lock`, `composer.json`,
  `composer.lock`, `Gemfile.lock`, `Cargo.toml`, `go.mod` and checks them
  against a curated local advisory database, with optional OSV online lookup.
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
- **Scan comparison**: pick two scans of the same project to see new, fixed
  and remaining findings, severity changes and the score delta.
- **Reports**: branded PDF (cover, TOC, summary tables, severity charts,
  detailed findings, remediation, page numbers), standalone HTML,
  machine-readable JSON, and SARIF 2.1.0 for code-scanning platforms.
- **Scan history**: SQLite-backed, searchable, with export and safe delete
  (deleting history never touches source project files).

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
│   ├── gui/               # 12 navigation pages + styles.qss
│   ├── scanner/           # file discovery, static/bug/vuln/secret/dep
│   │                      #   detection, OWASP/CWE mappers, scoring, comparison
│   ├── integrations/      # bandit, semgrep, ruff, eslint, gitleaks, osv
│   ├── reports/           # pdf, html, json, sarif
│   └── utils/             # logger, helpers, tool_checker, workers
├── assets/                # icon.png, logo.png
├── tests/                 # pytest suite + fixtures
└── docs/                  # USER_GUIDE.md, INSTALLATION.md, SCORING_METHODOLOGY.md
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
