"""Tests for the SQLite database layer."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from darkscan.database import Database, generate_scan_id
from darkscan.models import Finding, FindingStatus, ScanRecord, Severity, Confidence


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
