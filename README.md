# 🛡️ DARKSCAN — Application Security Intelligence

> **Advanced Code Analysis | Vulnerability Detection | Security Intelligence**

DARKSCAN is a powerful application security auditing platform designed primarily for Kali Linux. It helps developers, penetration testers, and security researchers identify vulnerabilities, exposed secrets, insecure configurations, coding bugs, and vulnerable dependencies through automated source-code analysis.

DARKSCAN provides a modern graphical interface, command-line scanning, security scoring, scan history, comparison tools, and professional security reports.

---

## 🚀 Key Features

### 1. Static Code Analysis
- Analyzes source code across multiple programming languages.
- Identifies suspicious coding patterns and potential security weaknesses.
- Detects syntax errors, unused imports, unreachable code, and insecure functions.
- Supports Python, JavaScript, TypeScript, Java, C, C++, PHP, Go, Ruby, Rust, HTML, CSS, SQL, Shell, YAML, JSON, XML, and Dockerfiles.

### 2. Vulnerability Detection
Detects potential security vulnerabilities, including:

- SQL Injection (SQLi)
- Cross-Site Scripting (XSS)
- Command Injection
- Path Traversal
- Insecure Deserialization
- Server-Side Request Forgery (SSRF)
- Weak Cryptography
- Hardcoded Credentials
- Insecure TLS Configuration
- Flask Debug Mode
- Insecure CORS Configuration

Findings are mapped to relevant OWASP Top 10 (2021) categories and CWE identifiers.

### 3. Secret Scanner
Identifies potentially exposed sensitive information, including:

- AWS credentials
- GitHub tokens
- Google API keys
- OpenAI API keys
- Slack tokens
- Stripe keys
- JWT tokens
- Private PEM/SSH keys
- Database connection URLs
- High-entropy secrets

**Security feature:** Detected secret values are masked in the application, logs, database, and reports.

### 4. Dependency Analysis
Analyzes project dependencies and identifies vulnerable, outdated, deprecated, or unpinned packages.

Supported dependency files include:
- requirements.txt
- pyproject.toml
- package.json
- package-lock.json
- yarn.lock
- composer.json
- composer.lock
- Gemfile.lock
- Cargo.toml
- go.mod

Supports local vulnerability advisories and optional online checks through OSV.

### 5. Multiple Scan Profiles

| Profile | Description |
|---|---|
| Quick Scan | Basic static analysis, bug detection, and secret scanning |
| Standard Scan | Full vulnerability detection, dependency analysis, and available external scanners |
| Deep Scan | Extended rules, Docker/IaC checks, and duplicate-code detection |

### 6. External Security Tool Integration

DARKSCAN can detect and integrate with the following tools:

| Tool | Purpose |
|---|---|
| Bandit | Python security analysis |
| Semgrep | Static application security testing |
| Ruff | Python linting and code analysis |
| ESLint | JavaScript and TypeScript analysis |
| Gitleaks | Secret detection |
| OSV-Scanner | Dependency vulnerability analysis |

These tools are optional. DARKSCAN does not automatically install them.

### 7. Security Scoring
- Generates a security score from 0–100.
- Provides severity-based risk assessment.
- Categorizes findings by Critical, High, Medium, Low, and Informational severity.
- Uses a documented scoring methodology.

### 8. Scan Comparison
Compare previous and current scans to identify:
- Newly discovered vulnerabilities.
- Fixed vulnerabilities.
- Remaining vulnerabilities.
- Severity changes.
- Dependency changes.
- Security score improvements or reductions.

### 9. Professional Security Reports

Export scan results in multiple formats:

- PDF — Detailed professional security report.
- HTML — Browser-readable security report.
- JSON — Structured scan results.
- SARIF 2.1.0 — Compatible with supported code-scanning platforms.

### 10. Modern Graphical Interface

DARKSCAN includes 12 main navigation sections:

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

---

## 💻 System Requirements

| Requirement | Minimum |
|---|---|
| Operating System | Kali Linux / Debian-based Linux |
| Python | 3.10 or newer |
| Recommended Python | 3.11+ |
| Disk Space | Approximately 150 MB |
| Interface | X11 or Wayland graphical session |
| Internet | Optional for online OSV checks |

---

## 📥 Download and Installation

### Method 1: Download from GitHub

1. Open this project's GitHub repository.
2. Click the green **Code** button.
3. Select **Download ZIP**.
4. Extract the downloaded ZIP file.
5. Open a terminal inside the extracted DARKSCAN directory.

Alternatively, clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/DARKSCAN.git
```

Navigate into the project:

```bash
cd DARKSCAN
```

Replace `YOUR-USERNAME` with the actual GitHub username and repository URL.

### Method 2: Install on Kali Linux

Make the installation script executable:

```bash
chmod +x install.sh
```

Run the installer:

```bash
./install.sh
```

The installer will:
- Check the Linux distribution and Python version.
- Install required system packages when needed.
- Create the application directory at `/opt/darkscan`.
- Create a Python virtual environment.
- Install required Python dependencies.
- Configure the application icon.
- Create a desktop application entry.
- Set up the `darkscan` terminal command.

**Note:** The installer may request administrator privileges for system-level installation.

---

## ▶️ How to Run DARKSCAN

### Option 1: Launch from Kali Linux

After installation:

1. Open the Kali Linux Applications menu.
2. Navigate to Development or Security.
3. Find DARKSCAN.
4. Click to launch the application.

### Option 2: Launch from Terminal

```bash
darkscan
```

### Option 3: Run Without Installing

Create a Python virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start DARKSCAN:

```bash
python run.py
```

---

## 🔍 How to Perform a Security Scan

Follow these steps to scan a project:

**Step 1 — Launch DARKSCAN**

Open DARKSCAN using the Kali Linux Applications menu or terminal.

**Step 2 — Select New Scan**

Navigate to the New Scan section.

**Step 3 — Select Project Directory**

Click Browse and select the source-code directory you want to analyze.

**Step 4 — Choose Scan Profile**

Select one of the available profiles:

- Quick
- Standard
- Deep

**Step 5 — Configure Scan Settings**

Configure excluded directories, file extensions, and maximum file size if required.

**Step 6 — Start Scan**

Click the Start Scan button to begin the analysis.

**Step 7 — Review Results**

After scanning, navigate to Vulnerability Results to examine discovered security issues.

**Step 8 — Generate Reports**

Open Security Reports and export your results in PDF, HTML, JSON, or SARIF format.

---

## 🖥️ Command-Line Usage

DARKSCAN also supports headless scanning without opening the graphical interface.

### Basic Scan

```bash
python run.py --cli /path/to/project
```

### Quick Scan

```bash
python run.py --cli /path/to/project --profile quick
```

### Standard Scan

```bash
python run.py --cli /path/to/project --profile standard
```

### Deep Scan

```bash
python run.py --cli /path/to/project --profile deep
```

### Specify Report Directory

```bash
python run.py --cli /path/to/project --profile standard --report-dir ./reports
```

CLI mode generates JSON and SARIF reports and stores scan records in the local SQLite database.

---

## ⚙️ Optional Security Tools

For additional scanning capabilities, you can install external tools individually.

**Bandit**
```bash
pip install bandit
```

**Semgrep**
```bash
pip install semgrep
```

**Ruff**
```bash
pip install ruff
```

**ESLint**
```bash
npm install -g eslint
```

**Gitleaks**

Download it from:
https://github.com/gitleaks/gitleaks/releases

**OSV-Scanner**

Download it from:
https://github.com/google/osv-scanner/releases

DARKSCAN automatically detects supported tools when they are available on your system.

---

## 📂 Project Structure

```text
DARKSCAN/
│
├── darkscan/
│   ├── scanner/
│   │   ├── static_analysis.py
│   │   ├── vulnerability_detection.py
│   │   ├── secret_scanner.py
│   │   ├── dependency_scanner.py
│   │   ├── bug_detection.py
│   │   ├── scoring.py
│   │   ├── comparison.py
│   │   ├── cwe_mapper.py
│   │   └── owasp_mapper.py
│   │
│   ├── gui/
│   ├── integrations/
│   ├── reports/
│   ├── utils/
│   ├── config.py
│   ├── database.py
│   └── models.py
│
├── docs/
│   ├── INSTALLATION.md
│   ├── USER_GUIDE.md
│   └── SCORING_METHODOLOGY.md
│
├── tests/
├── assets/
├── requirements.txt
├── install.sh
├── uninstall.sh
├── launch.sh
├── run.py
├── LICENSE
└── README.md
```

---

## 🗄️ Data Storage

DARKSCAN uses SQLite to store scan records, findings, and application data.

Default locations:

| Location | Purpose |
|---|---|
| `~/.local/share/darkscan/darkscan.db` | Scan database |
| `~/.local/share/darkscan/reports/` | Generated reports |
| `~/.local/share/darkscan/logs/` | Application logs |

These locations can be changed through the Settings section.

---

## 🧪 Running Tests

Install pytest:

```bash
pip install pytest
```

Run the test suite:

```bash
pytest tests/ -v
```

---

## 🔐 Security and Privacy

DARKSCAN is designed with a local-first approach.

- Scanned source code is not executed.
- Source code is not uploaded without explicit permission.
- Detected secrets are masked.
- External tools are not installed without user consent.
- Normal GUI operation does not require root privileges.
- Scan history deletion does not delete original project files.
- Online OSV checks are optional and disabled by default.

---

## ⚠️ Disclaimer

DARKSCAN is a static application security analysis tool intended for educational, research, and authorized security auditing purposes.

It cannot identify every possible vulnerability, particularly issues that only appear during runtime. Its security score is a heuristic risk indicator and does not guarantee that an application is secure.

Only scan source code and projects that you own or have explicit permission to assess.

The developer is not responsible for misuse or unauthorized security testing.

---

## 📚 Documentation

For additional information, check the documentation included in this repository:

- [Installation Guide](docs/INSTALLATION.md)
- [User Guide](docs/USER_GUIDE.md)
- [Security Scoring Methodology](docs/SCORING_METHODOLOGY.md)

---

## 📄 License

This project is licensed under the **MIT License**.

See the [LICENSE](LICENSE) file for details.

---

## ⭐ Support the Project

If you find DARKSCAN useful:

- Give this repository a ⭐ Star.
- Fork the repository.
- Report bugs through GitHub Issues.
- Suggest new security features.
- Share the project with other security researchers.

**DARKSCAN — Find Vulnerabilities. Protect Applications. Strengthen Security.** 🛡️
