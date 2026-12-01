"""Tests for the scan comparison engine."""

from __future__ import annotations

from datetime import datetime, timezone

from darkscan.database import generate_scan_id
from darkscan.models import Finding, ScanRecord, Severity, Confidence
from darkscan.scanner.comparison import compare


def _record(score: int) -> ScanRecord:
    return ScanRecord(
        scan_id=generate_scan_id(),
        project_name="proj",
        project_path="/tmp/proj",
        started_at=datetime.now(timezone.utc).isoformat(),
        finished_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=1.0,
        profile="standard",
        files_discovered=10,
        files_analyzed=10,
        files_skipped=0,
        files_failed=0,
        security_score=score,
        risk_level="Low",
    )


def _finding(title: str, severity=Severity.HIGH, cwe="CWE-89") -> Finding:
    return Finding(
        title=title,
        description="d",
        file_path="app.py",
        line_number=1,
        severity=severity,
        confidence=Confidence.MEDIUM,
        scanner="vulnerability_detection",
        category="security",
        cwe=cwe,
    )


def test_compare_new_and_fixed():
    base = _record(70)
    cur = _record(80)
    baseline_findings = [_finding("A"), _finding("B"), _finding("C")]
    current_findings = [_finding("A"), _finding("D")]
    result = compare(base, baseline_findings, cur, current_findings)
    assert len(result.new_findings) == 1
    assert result.new_findings[0].title == "D"
    assert len(result.fixed_findings) == 2
    assert {f.title for f in result.fixed_findings} == {"B", "C"}
    assert len(result.remaining_findings) == 1
    assert result.remaining_findings[0].title == "A"
    assert result.score_delta == 10
    assert result.score_direction == "improved"


def test_compare_no_changes():
    base = _record(80)
    cur = _record(80)
    findings = [_finding("A"), _finding("B")]
    result = compare(base, findings, cur, findings)
    assert len(result.new_findings) == 0
    assert len(result.fixed_findings) == 0
    assert len(result.remaining_findings) == 2
    assert result.score_delta == 0
    assert result.score_direction == "unchanged"


def test_compare_severity_changes():
    base = _record(70)
    cur = _record(60)
    baseline = [_finding("A", severity=Severity.LOW)]
    current = [_finding("A", severity=Severity.HIGH)]
    result = compare(base, baseline, cur, current)
    assert len(result.severity_changes) == 1
    change = result.severity_changes[0]
    assert change["from"] == "low"
    assert change["to"] == "high"
    assert result.score_delta == -10
    assert result.score_direction == "declined"


def test_compare_summary_counts():
    base = _record(50)
    cur = _record(75)
    baseline = [_finding("A"), _finding("B"), _finding("C")]
    current = [_finding("A"), _finding("D"), _finding("E")]
    result = compare(base, baseline, cur, current)
    summary = result.summary
    assert summary["new"] == 2
    assert summary["fixed"] == 2
    assert summary["remaining"] == 1
    assert summary["score_delta"] == 25
