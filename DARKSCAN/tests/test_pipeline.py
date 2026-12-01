"""Tests for dependency analysis, OWASP/CWE mappers, and scoring."""

from __future__ import annotations

from pathlib import Path

import pytest

from darkscan.config import Settings
from darkscan.models import Finding, Severity
from darkscan.scanner import cwe_mapper, dependency_scanner, owasp_mapper, scoring


FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def settings() -> Settings:
    return Settings()


# ---------------------------------------------------------------------------
# Dependency scanner
# ---------------------------------------------------------------------------


def test_dependency_scanner_finds_django(settings, tmp_path):
    # Write a proper requirements.txt with a known-vulnerable pin.
    req = tmp_path / "requirements.txt"
    req.write_text("django==2.2.0\nrequests==2.20.0\npyyaml==5.1\n")
    findings = dependency_scanner.analyze([], tmp_path, settings)
    packages = {getattr(f, "package", "").lower() for f in findings}
    assert "django" in packages


def test_dependency_scanner_finds_known_cve(settings, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("django==2.2.0\n")
    findings = dependency_scanner.analyze([], tmp_path, settings)
    # django 2.2.0 should match CVE-2021-33203 in our local advisory table.
    django_findings = [f for f in findings if getattr(f, "package", "").lower() == "django"]
    assert django_findings, "Expected at least one django finding"
    assert any("CVE-" in (f.cve or "") for f in django_findings)


def test_dependency_scanner_reports_source(settings, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("django==2.2.0\n")
    findings = dependency_scanner.analyze([], tmp_path, settings)
    assert findings, "Expected at least one finding"
    for f in findings:
        # Source field must be set so users know where the advisory came from.
        assert getattr(f, "source", "") != ""
        assert "darkscan-local-advisory" in getattr(f, "source", "") or "osv" in getattr(f, "source", "")


def test_dependency_scanner_marks_unpinned(settings, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests\nflask\n")
    findings = dependency_scanner.analyze([], tmp_path, settings)
    unpinned = [f for f in findings if "Unpinned" in f.title]
    assert len(unpinned) >= 2


# ---------------------------------------------------------------------------
# OWASP mapper
# ---------------------------------------------------------------------------


def test_owasp_categorize_short_code():
    assert owasp_mapper.categorize("A03").startswith("A03:2021")


def test_owasp_categorize_keyword():
    assert "Injection" in owasp_mapper.categorize("sql injection")
    assert "Cryptographic" in owasp_mapper.categorize("crypto")


def test_owasp_categorize_unknown_returns_empty():
    assert owasp_mapper.categorize("totally unrelated text") == ""


def test_owasp_summarize_groups_findings():
    findings = [
        Finding(title="x", description="d", file_path="a.py", line_number=1,
                severity=Severity.HIGH, owasp=owasp_mapper.categorize("A03")),
        Finding(title="y", description="d", file_path="b.py", line_number=2,
                severity=Severity.MEDIUM, owasp=owasp_mapper.categorize("A03")),
        Finding(title="z", description="d", file_path="c.py", line_number=3,
                severity=Severity.LOW, owasp=owasp_mapper.categorize("A02")),
    ]
    summary = owasp_mapper.summarize(findings)
    by_cat = {e["owasp"]: e for e in summary}
    assert by_cat[owasp_mapper.categorize("A03")]["count"] == 2
    assert by_cat[owasp_mapper.categorize("A02")]["count"] == 1


# ---------------------------------------------------------------------------
# CWE mapper
# ---------------------------------------------------------------------------


def test_cwe_describe_known():
    assert "SQL" in cwe_mapper.describe("CWE-89")
    assert "Path" in cwe_mapper.describe("CWE-22")


def test_cwe_describe_unknown():
    assert cwe_mapper.describe("CWE-99999") == "Not assigned"
    assert cwe_mapper.describe("") == "Not assigned"


def test_cwe_reference_url():
    ref = cwe_mapper.reference("CWE-89")
    assert ref and ref.endswith("/89.html")


def test_cwe_summarize():
    findings = [
        Finding(title="x", description="d", file_path="a.py", line_number=1, cwe="CWE-89"),
        Finding(title="y", description="d", file_path="b.py", line_number=2, cwe="CWE-89"),
        Finding(title="z", description="d", file_path="c.py", line_number=3, cwe="CWE-79"),
    ]
    summary = cwe_mapper.summarize(findings)
    by_cwe = {e["cwe"]: e for e in summary}
    assert by_cwe["CWE-89"]["count"] == 2
    assert by_cwe["CWE-79"]["count"] == 1


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


def test_scoring_empty_project_is_100():
    score, counts = scoring.compute_score([])
    assert score == 100
    assert counts["critical"] == 0


def test_scoring_critical_drops_score():
    f = Finding(title="x", description="d", file_path="a.py", line_number=1, severity=Severity.CRITICAL)
    score, _ = scoring.compute_score([f])
    assert score == 75  # 100 - 25


def test_scoring_dismissed_findings_excluded():
    from darkscan.models import FindingStatus
    f1 = Finding(title="x", description="d", file_path="a.py", line_number=1, severity=Severity.CRITICAL)
    f1.status = FindingStatus.FALSE_POSITIVE
    f2 = Finding(title="y", description="d", file_path="a.py", line_number=2, severity=Severity.HIGH)
    score, _ = scoring.compute_score([f1, f2])
    assert score == 88  # 100 - 12 (only the open HIGH counts)


def test_scoring_risk_bands():
    assert scoring.risk_band_for(95) == "Low"
    assert scoring.risk_band_for(70) == "Moderate"
    assert scoring.risk_band_for(50) == "Elevated"
    assert scoring.risk_band_for(30) == "High"
    assert scoring.risk_band_for(10) == "Critical"


def test_scoring_score_change():
    delta, direction = scoring.score_change(70, 80)
    assert delta == 10
    assert direction == "improved"
    delta, direction = scoring.score_change(80, 70)
    assert delta == -10
    assert direction == "declined"
    delta, direction = scoring.score_change(80, 80)
    assert delta == 0
    assert direction == "unchanged"


# ---------------------------------------------------------------------------
# Full pipeline
# ---------------------------------------------------------------------------


def test_pipeline_runs_end_to_end_on_fixtures(tmp_path):
    from darkscan.utils.workers import run_scan_pipeline
    from darkscan.config import Settings
    settings = Settings(db_path=str(tmp_path / "pipeline.db"))
    result = run_scan_pipeline(str(FIXTURES), settings, "deep")
    assert result.error == ""
    assert result.record.files_discovered > 0
    # Should find at least one of each category.
    cats = {f.category for f in result.findings}
    assert "security" in cats
    assert "secret" in cats
    assert "bug" in cats
    # Scanner statuses should be populated.
    assert "static_analysis" in result.scanner_statuses
