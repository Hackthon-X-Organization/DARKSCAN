"""HTML report generator (Jinja2 templates rendered to a standalone file)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from darkscan import __version__
from darkscan.config import APP_TITLE
from darkscan.models import Finding, ScanRecord
from darkscan.scanner.cwe_mapper import summarize as cwe_summary
from darkscan.scanner.compliance import DISCLAIMER as compliance_disclaimer
from darkscan.scanner.compliance import map_all as compliance_map_all
from darkscan.scanner.owasp_mapper import summarize as owasp_summary
from darkscan.scanner.risk_priority import assess, distribution, explanation_text
from darkscan.scanner.scoring import methodology_text


_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{{ app_title }} — Report</title>
<style>
  :root {
    --bg: #0a0e14; --panel: #131922; --panel2: #1b2330;
    --green: #00ff88; --cyan: #00ccff; --purple: #b388ff;
    --text: #c8d3e0; --muted: #6b7686;
    --sev-critical: #ff0044; --sev-high: #ff4400; --sev-medium: #ffcc00;
    --sev-low: #00ccff; --sev-info: #888888;
  }
  * { box-sizing: border-box; }
  body { background: var(--bg); color: var(--text);
         font-family: 'Inter','Segoe UI',sans-serif; margin: 0; padding: 0; }
  .cover { padding: 80px 40px; background: linear-gradient(135deg,#0a0e14,#131922);
           border-bottom: 4px solid var(--green); }
  .cover h1 { color: var(--green); font-size: 36px; margin: 0 0 8px; letter-spacing: 4px; }
  .cover h2 { color: var(--cyan); font-weight: 300; margin: 0 0 24px; font-size: 18px; }
  .cover .meta { color: var(--muted); font-size: 13px; line-height: 1.8; }
  .wrap { max-width: 1200px; margin: 0 auto; padding: 32px; }
  h2.section { color: var(--green); border-bottom: 1px solid #232b39;
               padding-bottom: 8px; margin-top: 40px; letter-spacing: 2px; }
  table { width: 100%; border-collapse: collapse; margin: 16px 0;
          background: var(--panel); border: 1px solid #232b39; }
  th { background: var(--panel2); color: var(--green); text-align: left;
       padding: 10px 12px; font-size: 12px; letter-spacing: 1px; }
  td { padding: 10px 12px; border-top: 1px solid #1d2433; font-size: 13px; }
  .sev-critical { color: var(--sev-critical); font-weight: bold; }
  .sev-high { color: var(--sev-high); font-weight: bold; }
  .sev-medium { color: var(--sev-medium); font-weight: bold; }
  .sev-low { color: var(--sev-low); }
  .sev-informational { color: var(--sev-info); }
  .score { font-size: 56px; font-weight: bold; color: {{ score_color }}; }
  .stat-grid { display: grid; grid-template-columns: repeat(4,1fr); gap: 12px; }
  .stat { background: var(--panel); border: 1px solid #232b39; padding: 16px; }
  .stat .label { color: var(--muted); font-size: 11px; text-transform: uppercase; }
  .stat .value { color: var(--green); font-size: 24px; margin-top: 4px; }
  .finding { background: var(--panel); border: 1px solid #232b39;
             padding: 12px 16px; margin: 12px 0; border-left: 3px solid var(--sev-medium); }
  .finding.critical { border-left-color: var(--sev-critical); }
  .finding.high { border-left-color: var(--sev-high); }
  .finding.medium { border-left-color: var(--sev-medium); }
  .finding.low { border-left-color: var(--sev-low); }
  .finding.informational { border-left-color: var(--sev-info); }
  .finding h4 { margin: 0 0 4px; color: var(--text); }
  .finding .loc { color: var(--cyan); font-family: monospace; font-size: 12px; }
  pre { background: #0a0e14; border: 1px solid #232b39; padding: 10px;
        overflow-x: auto; color: #d8e0ec; font-family: 'JetBrains Mono',monospace;
        font-size: 12px; }
  .footer { color: var(--muted); text-align: center; padding: 24px; font-size: 12px;
            border-top: 1px solid #232b39; margin-top: 40px; }
  .muted-note { color: var(--muted); font-size: 12px; }
  code { background: var(--panel2); padding: 1px 4px; border-radius: 3px;
         color: var(--cyan); font-family: monospace; }
</style>
</head>
<body>
<div class="cover">
  <h1>DARKSCAN</h1>
  <h2>APPLICATION SECURITY INTELLIGENCE — REPORT</h2>
  <div class="meta">
    Project: <strong>{{ record.project_name }}</strong><br>
    Path: <code>{{ record.project_path }}</code><br>
    Scan ID: <code>{{ record.scan_id }}</code><br>
    Started: {{ started }}<br>
    Finished: {{ finished }}<br>
    Duration: {{ duration }}<br>
    Profile: {{ record.profile }}
  </div>
</div>

<div class="wrap">

  <h2 class="section">Executive Summary</h2>
  <div class="stat-grid">
    <div class="stat"><div class="label">Files Discovered</div><div class="value">{{ record.files_discovered }}</div></div>
    <div class="stat"><div class="label">Files Analyzed</div><div class="value">{{ record.files_analyzed }}</div></div>
    <div class="stat"><div class="label">Findings</div><div class="value">{{ total_findings }}</div></div>
    <div class="stat"><div class="label">Risk Level</div><div class="value">{{ record.risk_level }}</div></div>
  </div>

  <div class="stat-grid" style="margin-top: 12px">
    <div class="stat"><div class="label">Critical</div><div class="value sev-critical">{{ record.findings_critical }}</div></div>
    <div class="stat"><div class="label">High</div><div class="value sev-high">{{ record.findings_high }}</div></div>
    <div class="stat"><div class="label">Medium</div><div class="value sev-medium">{{ record.findings_medium }}</div></div>
    <div class="stat"><div class="label">Low / Info</div><div class="value">{{ record.findings_low + record.findings_informational }}</div></div>
  </div>

  <h2 class="section">Security Score</h2>
  <div class="score">{{ record.security_score }}/100</div>
  <p>Risk level: <strong>{{ record.risk_level }}</strong></p>
  <pre>{{ methodology }}</pre>

  <h2 class="section">Risk Priority</h2>
  <p class="muted-note">{{ priority_explanation }}</p>
  <table>
    <tr><th>P1 — act now</th><th>P2</th><th>P3</th><th>P4</th><th>P5 — backlog</th></tr>
    <tr>
      <td class="sev-critical">{{ priority_distribution['P1'] }}</td>
      <td class="sev-high">{{ priority_distribution['P2'] }}</td>
      <td class="sev-medium">{{ priority_distribution['P3'] }}</td>
      <td class="sev-low">{{ priority_distribution['P4'] }}</td>
      <td>{{ priority_distribution['P5'] }}</td>
    </tr>
  </table>

  <h2 class="section">Scanner Status</h2>
  <table>
    <tr><th>Scanner</th><th>Status</th></tr>
    {% for name, status in scanner_statuses.items() %}
    <tr><td>{{ name }}</td><td>{{ status }}</td></tr>
    {% endfor %}
  </table>

  <h2 class="section">OWASP Mapping</h2>
  {% if owasp %}
  <table>
    <tr><th>Category</th><th>Findings</th><th>Files</th><th>Severity</th><th>Remediation</th></tr>
    {% for entry in owasp %}
    <tr>
      <td>{{ entry.owasp }}</td>
      <td>{{ entry.count }}</td>
      <td>{{ entry.files }}</td>
      <td class="sev-{{ entry.severity }}">{{ entry.severity }}</td>
      <td>{{ entry.remediation }}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p>No OWASP-mapped findings.</p>
  {% endif %}

  <h2 class="section">CWE Mapping</h2>
  {% if cwe %}
  <table>
    <tr><th>CWE</th><th>Description</th><th>Findings</th><th>Files</th></tr>
    {% for entry in cwe %}
    <tr>
      <td><code>{{ entry.cwe }}</code></td>
      <td>{{ entry.description }}</td>
      <td>{{ entry.count }}</td>
      <td>{{ entry.files }}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p>No CWE-mapped findings.</p>
  {% endif %}

  <h2 class="section">Compliance Mapping</h2>
  <p class="muted">{{ compliance_disclaimer }}</p>
  <table>
    <tr><th>Framework</th><th>Mapped findings</th><th>Unmapped</th><th>Controls touched</th></tr>
    {% for fw in compliance %}
    <tr>
      <td>{{ fw.name }}</td>
      <td>{{ fw.mapped_findings }}</td>
      <td>{{ fw.unmapped_findings }}</td>
      <td>{{ fw.controls|length }}</td>
    </tr>
    {% endfor %}
  </table>

  <h2 class="section">Detailed Findings</h2>
  {% for f in findings %}
  <div class="finding {{ f.severity.value }}">
    <h4>{{ f.title }}{% if f.rule_id %} <code>{{ f.rule_id }}</code>{% endif %}</h4>
    {% set pr = priorities[f.fingerprint] %}
    <div class="loc">{{ f.file_path }}:{{ f.line_number }} — {{ f.scanner }} —
      <span class="sev-{{ f.severity.value }}">{{ f.severity.value|upper }}</span> /
      confidence: {{ f.confidence.value }} /
      priority: <strong>{{ pr.level }}</strong></div>
    <p>{{ f.description }}</p>
    {% if f.code_snippet %}<pre>{{ f.code_snippet }}</pre>{% endif %}
    {% if f.cwe or f.owasp or f.cve %}
    <p>
      {% if f.cwe %}<code>{{ f.cwe }}</code>{% endif %}
      {% if f.owasp %} · {{ f.owasp }}{% endif %}
      {% if f.cve %} · <code>{{ f.cve }}</code>{% endif %}
    </p>
    {% endif %}
    {% if pr.reasons %}<p><strong>Priority reasons:</strong> {{ pr.reasons|join(' · ') }}</p>{% endif %}
    {% if pr.missing_intelligence %}<p><strong>Missing intelligence:</strong> {{ pr.missing_intelligence|join(' · ') }}</p>{% endif %}
    {% if f.remediation %}<p><strong>Remediation:</strong> {{ f.remediation }}</p>{% endif %}
  </div>
  {% endfor %}

  <h2 class="section">Scan Limitations</h2>
  <ul>
    <li>Static analysis cannot detect runtime-only vulnerabilities.</li>
    <li>External scanners were invoked only when installed and enabled by the chosen profile.</li>
    <li>Dependency checks use a curated local advisory database unless OSV online lookup was enabled.</li>
    <li>DARKSCAN never executes scanned source code; findings are based on static patterns.</li>
    <li>Risk priority is a triage tier, not a CVSS score; missing intelligence is listed per finding.</li>
  </ul>

  <div class="footer">
    DARKSCAN {{ app_version }} — generated {{ generated_at }}
  </div>
</div>
</body>
</html>
"""


def generate(record: ScanRecord, findings: List[Finding], scanner_statuses: Dict[str, str]) -> str:
    from jinja2 import Template

    score = record.security_score
    if score >= 80:
        score_color = "#00ff88"
    elif score >= 60:
        score_color = "#ffcc00"
    elif score >= 40:
        score_color = "#ff8800"
    else:
        score_color = "#ff0044"

    started = record.started_at.replace("T", " ").split(".")[0]
    finished = record.finished_at.replace("T", " ").split(".")[0]
    mins = int(record.duration_seconds // 60)
    secs = int(record.duration_seconds % 60)
    duration = f"{mins}m {secs}s"

    template = Template(_TEMPLATE, autoescape=True)
    priorities = {f.fingerprint: assess(f) for f in findings}
    return template.render(
        app_title=APP_TITLE,
        app_version=__version__,
        record=record,
        findings=findings,
        priorities=priorities,
        priority_distribution=distribution(findings),
        priority_explanation=explanation_text(),
        scanner_statuses=scanner_statuses,
        owasp=owasp_summary(findings),
        cwe=cwe_summary(findings),
        compliance=[
            compliance_map_all(findings)[k] for k in
            ("owasp_top10", "owasp_asvs", "cwe_top25", "nist_ssdf", "pci_dss", "iso27001", "cis_docker")
        ],
        compliance_disclaimer=compliance_disclaimer,
        methodology=methodology_text(),
        total_findings=len(findings),
        started=started,
        finished=finished,
        duration=duration,
        generated_at=datetime.now(timezone.utc).isoformat(),
        score_color=score_color,
    )


def write(html: str, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        fh.write(html)
    return path
