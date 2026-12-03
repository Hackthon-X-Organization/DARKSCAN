"""Tests for the report generators (PDF, HTML, JSON, SARIF)."""

from __future__ import annotations

import json
from datetime import datetime, timezone


from darkscan.database import generate_scan_id
from darkscan.models import Finding, ScanRecord, Severity, Confidence
from darkscan.reports import html_report, json_report, pdf_report, sarif_report


def _record() -> ScanRecord:
    return ScanRecord(
        scan_id=generate_scan_id(),
        project_name="test-project",
        project_path="/tmp/test-project",
        started_at=datetime.now(timezone.utc).isoformat(),
        finished_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=2.5,
        profile="standard",
        files_discovered=10,
        files_analyzed=8,
        files_skipped=1,
        files_failed=1,
        security_score=72,
        risk_level="Moderate",
        findings_critical=1,
        findings_high=2,
        findings_medium=3,
        findings_low=1,
        findings_informational=1,
        scanners_used="static_analysis,bug_detection",
        scanners_unavailable="",
    )


def _findings() -> list[Finding]:
    return [
        Finding(title="SQL injection in /login",
                description="User input interpolated into query.",
                file_path="app/auth.py",
                line_number=42,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                scanner="vulnerability_detection",
                category="security",
                cwe="CWE-89",
                owasp="A03:2021 — Injection",
                remediation="Use parameterized queries."),
        Finding(title="Hardcoded password",
                # Concatenation avoids a self-matching credential pattern in
                # this source file (runtime value unchanged).
                description="password = " + "'abc123'",
                file_path="app/config.py",
                line_number=10,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                scanner="secret_scanner",
                category="secret",
                cwe="CWE-798",
                remediation="Use env var."),
    ]


def test_json_report_valid(tmp_path):
    rec = _record()
    findings = _findings()
    report = json_report.generate(rec, findings, {"static_analysis": "ok (2)"})
    out = tmp_path / "report.json"
    json_report.write(report, out)
    data = json.loads(out.read_text())
    assert data["schema"] == "darkscan.report.v1"
    assert data["scan"]["project_name"] == "test-project"
    assert len(data["findings"]) == 2
    assert data["scan"]["security_score"] == 72


def test_sarif_report_valid(tmp_path):
    rec = _record()
    findings = _findings()
    report = sarif_report.generate(rec, findings)
    out = tmp_path / "report.sarif"
    sarif_report.write(report, out)
    data = json.loads(out.read_text())
    assert data["version"] == "2.1.0"
    assert len(data["runs"]) == 1
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "DARKSCAN"
    assert len(run["results"]) == 2
    # Each result must have ruleId, level, message and locations
    for r in run["results"]:
        assert "ruleId" in r
        assert "level" in r
        assert "message" in r
        assert "locations" in r
        assert len(r["locations"]) >= 1


def test_html_report_renders(tmp_path):
    rec = _record()
    findings = _findings()
    html = html_report.generate(rec, findings, {"static_analysis": "ok (2)"})
    assert "DARKSCAN" in html
    assert "SQL injection" in html
    assert "Hardcoded password" in html
    out = tmp_path / "report.html"
    html_report.write(html, out)
    content = out.read_text()
    assert "<html" in content.lower()
    assert "test-project" in content


def test_pdf_report_renders(tmp_path):
    rec = _record()
    findings = _findings()
    out = tmp_path / "report.pdf"
    pdf_report.generate(rec, findings, {"static_analysis": "ok (2)"}, out)
    assert out.exists()
    assert out.stat().st_size > 1024
    # Verify PDF magic bytes
    with out.open("rb") as fh:
        head = fh.read(4)
    assert head == b"%PDF"


def test_json_report_contains_owasp_and_cwe():
    rec = _record()
    findings = _findings()
    report = json_report.generate(rec, findings, {"x": "ok (1)"})
    assert "owasp_summary" in report
    assert "cwe_summary" in report
    assert any(e["cwe"] == "CWE-89" for e in report["cwe_summary"])
