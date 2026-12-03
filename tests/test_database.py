"""Tests for the SQLite database layer."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from darkscan.database import Database, generate_scan_id
from darkscan.models import (
    Confidence, DependencyFinding, Finding, FindingStatus, ScanRecord,
    SecretFinding, Severity,
)


@pytest.fixture
def db(tmp_path) -> Database:
    return Database(str(tmp_path / "test.db"))


def _make_record(db) -> ScanRecord:
    return ScanRecord(
        scan_id=generate_scan_id(),
        project_name="test-project",
        project_path="/tmp/test-project",
        started_at=datetime.now(timezone.utc).isoformat(),
        finished_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=1.5,
        profile="standard",
        files_discovered=10,
        files_analyzed=8,
        files_skipped=1,
        files_failed=1,
        security_score=70,
        risk_level="Moderate",
        findings_critical=1,
        findings_high=2,
        findings_medium=3,
        findings_low=4,
        findings_informational=5,
    )


def _make_findings() -> list[Finding]:
    return [
        Finding(title="Test SQL injection",
                description="desc",
                file_path="app/models.py",
                line_number=42,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                scanner="vulnerability_detection",
                category="security",
                cwe="CWE-89"),
        Finding(title="Test eval",
                description="desc",
                file_path="app/views.py",
                line_number=12,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                scanner="vulnerability_detection",
                category="security",
                cwe="CWE-95"),
    ]


def test_save_and_list_scan(db):
    record = _make_record(db)
    findings = _make_findings()
    db.save_scan(record, findings)
    scans = db.list_scans()
    assert len(scans) == 1
    assert scans[0].scan_id == record.scan_id


def test_get_findings(db):
    record = _make_record(db)
    findings = _make_findings()
    db.save_scan(record, findings)
    loaded = db.get_findings(record.scan_id)
    assert len(loaded) == 2
    titles = {f.title for f in loaded}
    assert "Test SQL injection" in titles
    assert "Test eval" in titles


def test_update_finding_status(db):
    record = _make_record(db)
    findings = _make_findings()
    db.save_scan(record, findings)
    fp = findings[0].fingerprint
    db.update_finding_status(record.scan_id, fp, FindingStatus.FALSE_POSITIVE, comment="test")
    loaded = db.get_findings(record.scan_id)
    target = next(f for f in loaded if f.fingerprint == fp)
    assert target.status == FindingStatus.FALSE_POSITIVE
    assert target.comment == "test"
    # History
    history = db.finding_history(record.scan_id, fp)
    assert len(history) == 1
    assert history[0]["new_status"] == "false_positive"


def test_delete_scan(db):
    record = _make_record(db)
    findings = _make_findings()
    db.save_scan(record, findings)
    db.delete_scan(record.scan_id)
    assert db.get_scan(record.scan_id) is None
    assert db.get_findings(record.scan_id) == []


def test_settings_round_trip(db):
    db.set_setting("foo", {"a": 1, "b": [1, 2]})
    val = db.get_setting("foo")
    assert val == {"a": 1, "b": [1, 2]}


def test_settings_default(db):
    assert db.get_setting("nonexistent", default=42) == 42


def test_get_findings_restores_subclasses(db):
    """Regression (v1.2.2): get_findings() used to rebuild every row as a
    plain Finding, so reloaded dependency findings lost package/installed_
    version/CVE/fix data and reloaded secret findings lost masked_value —
    the Vulnerability Intelligence and Dependency pages showed empty columns
    ("Select a scan with dependency findings first" impression)."""
    record = _make_record(db)
    dep = DependencyFinding(
        title="Vulnerable dependency: flask 1.1.1",
        description="matches vulnerable range",
        file_path="requirements.txt", line_number=5,
        severity=Severity.MEDIUM, confidence=Confidence.HIGH,
        scanner="dependency_scanner", category="dependency",
        cwe="CWE-1104", cve="CVE-2023-30861",
        package="flask", installed_version="1.1.1",
        vulnerable_range="<2.2.5", fixed_version="2.2.5",
        source="darkscan-local-advisory (requirements.txt)",
        reachable="no", reachability_evidence="no imports",
    )
    sec = SecretFinding(
        title="Generic API key", description="hardcoded key",
        file_path="app.py", line_number=3,
        severity=Severity.HIGH, confidence=Confidence.MEDIUM,
        scanner="secret_scanner", category="secret",
        masked_value="sk-1***cdef", secret_type="generic-api-key",
    )
    plain = Finding(title="Plain finding", description="d", file_path="a.py",
                    line_number=1, severity=Severity.LOW,
                    confidence=Confidence.HIGH, scanner="static_analysis")
    db.save_scan(record, [dep, sec, plain])

    loaded = db.get_findings(record.scan_id)
    by_fp = {f.fingerprint: f for f in loaded}

    ld = by_fp[dep.fingerprint]
    assert type(ld).__name__ == "DependencyFinding"
    assert ld.package == "flask"
    assert ld.installed_version == "1.1.1"
    assert ld.cve == "CVE-2023-30861"
    assert ld.fixed_version == "2.2.5"
    assert ld.reachable == "no"

    ls = by_fp[sec.fingerprint]
    assert type(ls).__name__ == "SecretFinding"
    assert ls.masked_value == "sk-1***cdef"

    lp = by_fp[plain.fingerprint]
    assert type(lp).__name__ == "Finding"

    # Legacy rows (missing subclass fields) must still load via defaults.
    import json as _json
    with db.transaction() as conn:
        row = conn.execute(
            "INSERT INTO findings (scan_id, fingerprint, title, severity, "
            "confidence, file_path, line_number, scanner, category, cwe, "
            "owasp, cve, status, comment, data, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (record.scan_id, "legacyfp1", "Legacy dep row", "high", "high",
             "req.txt", 0, "dependency_scanner", "dependency", "CWE-1104",
             "", "CVE-OLD", "open", "",
             _json.dumps({"category": "dependency", "title": "Legacy dep row",
                          "description": "old row", "file_path": "req.txt",
                          "line_number": 0, "severity": "high",
                          "confidence": "high", "scanner": "dependency_scanner",
                          "package": "oldpkg"}), "2026-01-01T00:00:00"),
        )
    loaded2 = db.get_findings(record.scan_id)
    legacy_f = next(f for f in loaded2 if f.title == "Legacy dep row")
    assert type(legacy_f).__name__ == "DependencyFinding"
    assert legacy_f.package == "oldpkg"
    assert legacy_f.reachable == "unknown"  # dataclass default applied
