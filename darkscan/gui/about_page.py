"""About DARKSCAN page."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QTextEdit, QVBoxLayout, QWidget

from darkscan import __author__, __license__, __version__
from darkscan.scanner.scoring import methodology_text


class AboutPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        layout = QVBoxLayout(self)

        title = QLabel("ABOUT DARKSCAN")
        title.setObjectName("h1")
        layout.addWidget(title)

        info = QLabel(f"""
<b>DARKSCAN — APPLICATION SECURITY INTELLIGENCE</b><br/><br/>
<b>Version:</b> {__version__}<br/>
<b>Author:</b> {__author__}<br/>
<b>License:</b> {__license__}<br/><br/>
<em>Advanced Code Analysis. Vulnerability Detection. Security Intelligence.</em>
""")
        info.setTextFormat(Qt.TextFormat.RichText)
        info.setWordWrap(True)
        layout.addWidget(info)

        layout.addWidget(QLabel("Overview"))
        overview = QTextEdit()
        overview.setReadOnly(True)
        overview.setHtml("""
<p>DARKSCAN is a professional application security auditing platform for Kali Linux.
It scans local source-code directories, analyzes source files and configuration,
detects bugs and security vulnerabilities, identifies exposed secrets, analyzes
dependencies, and produces branded security reports in PDF, HTML, JSON and
SARIF 2.1.0 formats.</p>

<p><b>What it does:</b></p>
<ul>
  <li>Static analysis of Python, JavaScript, TypeScript, Java, C/C++, PHP, Go, Ruby,
      Rust, HTML, CSS, SQL, Shell, YAML, JSON, XML, Dockerfile and config files.</li>
  <li>OWASP Top 10 (2021) and CWE mapping.</li>
  <li>Secret detection with masking, entropy analysis and false-positive filtering.</li>
  <li>Dependency vulnerability analysis using a bundled advisory database,
      optionally augmented by online OSV lookups.</li>
  <li>Transparent security scoring (0-100) with documented methodology.</li>
  <li>Scan comparison (new / fixed / remaining findings, score delta).</li>
  <li>SQLite-backed scan history with finding-status audit trail
      (false positive, accepted risk, fixed).</li>
  <li>Integrations with Bandit, Semgrep, Ruff, ESLint, Gitleaks and OSV Scanner
      when installed.</li>
</ul>

<p><b>What it does NOT do:</b></p>
<ul>
  <li>It never executes scanned source code.</li>
  <li>It never uploads source code anywhere without explicit permission.</li>
  <li>It never invents CVE identifiers.</li>
  <li>It never installs external tools without your consent.</li>
  <li>It never displays raw secret values — all secrets are masked.</li>
</ul>
""")
        layout.addWidget(overview, 1)

        layout.addWidget(QLabel("Security Score Methodology"))
        methodology = QTextEdit()
        methodology.setReadOnly(True)
        methodology.setPlainText(methodology_text())
        methodology.setMaximumHeight(220)
        layout.addWidget(methodology)

        layout.addWidget(QLabel("Disclaimer"))
        disclaimer = QLabel(
            "DARKSCAN is a static-analysis tool. It cannot detect runtime-only "
            "vulnerabilities. The security score is a heuristic risk indicator, "
            "NOT a guarantee that the application is secure. Use it as one input "
            "among many in a broader security program."
        )
        disclaimer.setWordWrap(True)
        disclaimer.setStyleSheet("color:#ffcc00;padding:6px;border:1px solid #ffcc00;")
        layout.addWidget(disclaimer)

    def on_show(self) -> None:
        pass
