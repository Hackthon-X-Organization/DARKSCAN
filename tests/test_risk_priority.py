"""Tests for the risk-priority assessment (triage tiers, NOT CVSS)."""

from __future__ import annotations

from darkscan.models import Confidence, DependencyFinding, Finding, Severity
from darkscan.scanner.risk_priority import assess, assess_all, distribution, explanation_text


def _finding(**kwargs) -> Finding:
    base = dict(
        title="Test finding",
        description="d",
        file_path="app.py",
        line_number=1,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-89",
    )
    base.update(kwargs)
    return Finding(**base)


def test_high_severity_exploitable_is_p1():
    rp = assess(_finding())
    assert rp.level in ("P1", "P2")
    assert any("CWE-89" in r for r in rp.reasons)


def test_low_confidence_reduces_score():
    high = assess(_finding(confidence=Confidence.HIGH))
    low = assess(_finding(confidence=Confidence.LOW))
    assert low.score < high.score


def test_secret_findings_get_priority_boost():
    plain = assess(_finding(title="x", cwe=""))
    secret = assess(_finding(title="x", cwe="", category="secret"))
    assert secret.score > plain.score
    assert any("credential" in r for r in secret.reasons)


def test_informational_is_backlog():
    rp = assess(_finding(severity=Severity.INFORMATIONAL, confidence=Confidence.LOW, cwe=""))
    assert rp.level == "P5"


def test_dependency_missing_intelligence_is_explicit():
    dep = DependencyFinding(
        title="Vulnerable dependency",
        description="d",
        file_path="requirements.txt",
        severity=Severity.HIGH,
        cwe="CWE-1104",
        package="requests",
        installed_version="2.20.0",
    )
    rp = assess(dep)
    # No enrichment ran -> the fields stay unknown and MUST be listed.
    assert dep.known_exploited == "unknown"
    assert dep.epss_score == ""
    assert any("KEV" in m for m in rp.missing_intelligence)
    assert any("EPSS" in m for m in rp.missing_intelligence)


def test_dependency_kev_boost_only_from_real_data():
    dep = DependencyFinding(
        title="Vulnerable dependency",
        description="d",
        file_path="requirements.txt",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-1104",
        package="log4j",
        installed_version="2.0",
        known_exploited="yes",
    )
    rp = assess(dep)
    assert any("KEV" in r for r in rp.reasons)
    assert rp.score >= 75 and rp.level == "P1"


def test_distribution_and_assess_all_shapes():
    findings = [_finding(), _finding(severity=Severity.LOW, cwe="")]
    dist = distribution(findings)
    assert set(dist) == {"P1", "P2", "P3", "P4", "P5"}
    assert sum(dist.values()) == 2
    entries = assess_all(findings)
    assert all({"level", "score", "reasons", "missing_intelligence"} <= set(e) for e in entries)


def test_explanation_disclaims_cvss():
    assert "NOT a CVSS score" in explanation_text()
