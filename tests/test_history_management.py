"""Regression tests: scan history management (additive in v1.1).

Covers outcome recording, filtered listing, statistics, selective deletion,
date-based cleanup, CLEAR ALL HISTORY with rollback, and migration of an
ORIGINAL-schema database.
"""

import sqlite3

import pytest

from darkscan.database import Database
from darkscan.models import Finding, ScanRecord


@pytest.fixture()
def db(tmp_path):
    return Database(str(tmp_path / "history.db"))


def _record(scan_id="s1", path="/proj", finished="2026-01-01T00:00:10", score=90,
            name="proj"):
    return ScanRecord(
        scan_id=scan_id, project_name=name, project_path=path,
        started_at="2026-01-01T00:00:00", finished_at=finished,
        duration_seconds=10.0, profile="quick", files_discovered=2, files_analyzed=2,
        files_skipped=0, files_failed=0, security_score=score, risk_level="Low",
    )


def test_record_scan_outcome_failed_and_cancelled(db):
    db.save_scan(_record(), [Finding(title="t", description="d", file_path="a.py")])
    db.record_scan_outcome("f1", "proj", "/proj", "quick",
                           "2026-01-02T00:00:00", "2026-01-02T00:00:05", 5.0, "failed", "boom")
    db.record_scan_outcome("c1", "proj", "/proj", "quick",
                           "2026-01-03T00:00:00", "2026-01-03T00:00:05", 5.0, "cancelled", "user")
    stats = db.scan_history_stats()
    assert stats["total_scans"] == 3
    assert stats["successful"] == 1
    assert stats["failed"] == 1
    assert stats["cancelled"] == 1


def test_list_scans_filtered_by_status(db):
    db.save_scan(_record("s1"), [])
    db.record_scan_outcome("f1", "proj", "/proj", "quick",
                           "2026-01-02T00:00:00", "2026-01-02T00:00:05", 5.0, "failed", "x")
    assert [s.scan_id for s in db.list_scans_filtered(status="failed")] == ["f1"]
    assert len(db.list_scans_filtered(status="success")) == 1


def test_list_scans_filtered_by_project_profile_severity(db):
    rec = _record("s1")
    rec.profile = "deep"
    rec.findings_informational = 1  # counters live on the scan row
    db.save_scan(rec, [Finding(title="t", description="d", file_path="a.py")])
    db.save_scan(_record("s2", path="/other", score=20, name="other"), [])
    assert [s.scan_id for s in db.list_scans_filtered(profile="deep")] == ["s1"]
    assert [s.scan_id for s in db.list_scans_filtered(project="proj")] == ["s1"]
    # s1 has only an informational finding; nothing critical anywhere
    assert db.list_scans_filtered(min_severity="critical") == []
    assert len(db.list_scans_filtered(min_severity="informational")) == 1


def test_delete_scans_removes_findings_and_decisions(db):
    rec = _record("s1")
    db.save_scan(rec, [Finding(title="t", description="d", file_path="a.py")])
    fp = db.get_findings("s1")[0].fingerprint
    db.update_finding_status("s1", fp, Finding.FIXED if hasattr(Finding, "FIXED") else __import__("darkscan.models", fromlist=["FindingStatus"]).FindingStatus.FIXED)
    deleted = db.delete_scans(["s1"])
    assert deleted == 1
    assert db.count_scans() == 0
    assert db.get_findings("s1") == []
    assert db.finding_history("s1", fp) == []


def test_delete_scans_older_than(db):
    db.save_scan(_record("old1", finished="2025-06-01T00:00:00"), [])
    db.save_scan(_record("old2", finished="2025-12-31T23:59:59"), [])
    db.save_scan(_record("new", finished="2026-06-01T00:00:00"), [])
    result = db.delete_scans_older_than("2026-01-01T00:00:00")
    assert result["scans"] == 2
    assert [s.scan_id for s in db.list_scans()] == ["new"]


def test_clear_all_history_keeps_settings_and_rolls_back(db, monkeypatch):
    db.save_scan(_record("s1"), [Finding(title="t", description="d", file_path="a.py")])
    db.set_setting("settings", {"default_profile": "quick"})
    db.log_event("TEST", "event before clear")

    result = db.clear_all_history()
    assert result["scans"] == 1
    assert result["findings"] == 1
    assert db.count_scans() == 0
    assert db.get_findings("s1") == []
    # Settings and activity events are NOT part of scan history
    assert db.get_setting("settings") == {"default_profile": "quick"}
    assert any(e["kind"] == "TEST" for e in db.recent_events())

    # Failure injection: deleting scans raises -> full rollback. sqlite3
    # connections are created via sqlite3.connect inside Database.transaction,
    # so patching connect() lets us inject a failure while every other
    # statement still hits the real database.
    db.save_scan(_record("s2"), [Finding(title="t2", description="d", file_path="b.py")])
    real_connect = sqlite3.connect

    class BrokenConn:
        def __init__(self, conn):
            self._conn = conn

        def __getattr__(self, name):
            return getattr(self._conn, name)

        def __setattr__(self, name, value):
            setattr(self._conn, name, value)

        def execute(self, sql, *args, **kwargs):
            if sql.startswith("DELETE FROM scans"):
                raise RuntimeError("injected failure")
            return self._conn.execute(sql, *args, **kwargs)

    def broken_connect(*args, **kwargs):
        return BrokenConn(real_connect(*args, **kwargs))

    monkeypatch.setattr("darkscan.database.sqlite3.connect", broken_connect)
    with pytest.raises(RuntimeError):
        db.clear_all_history()
    monkeypatch.undo()
    # Rollback preserved the scan
    assert db.count_scans() == 1
    assert db.get_findings("s2")


def test_old_schema_database_migrates_additively(tmp_path):
    """A database created with the ORIGINAL 1.0.x schema must keep working."""
    path = str(tmp_path / "legacy.db")
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE scans (
            scan_id TEXT PRIMARY KEY, project_name TEXT NOT NULL,
            project_path TEXT NOT NULL, started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL, duration_seconds REAL NOT NULL,
            profile TEXT NOT NULL, files_discovered INTEGER NOT NULL,
            files_analyzed INTEGER NOT NULL, files_skipped INTEGER NOT NULL,
            files_failed INTEGER NOT NULL, security_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL, findings_critical INTEGER DEFAULT 0,
            findings_high INTEGER DEFAULT 0, findings_medium INTEGER DEFAULT 0,
            findings_low INTEGER DEFAULT 0, findings_informational INTEGER DEFAULT 0,
            scanners_used TEXT DEFAULT '', scanners_unavailable TEXT DEFAULT '',
            report_paths TEXT DEFAULT '', config_snapshot TEXT DEFAULT '',
            notes TEXT DEFAULT ''
        );
        INSERT INTO scans VALUES ('legacy', 'legacyproj', '/legacy',
            '2025-01-01T00:00:00', '2025-01-01T00:00:30', 30.0, 'standard',
            5, 5, 0, 0, 70, 'Moderate', 1, 2, 3, 4, 5, '', '', '', '', '');
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
            confidence TEXT NOT NULL, file_path TEXT NOT NULL,
            line_number INTEGER DEFAULT 0, scanner TEXT NOT NULL,
            category TEXT DEFAULT '', cwe TEXT DEFAULT '', owasp TEXT DEFAULT '',
            cve TEXT DEFAULT '', status TEXT DEFAULT 'open', comment TEXT DEFAULT '',
            data TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE finding_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL, old_status TEXT, new_status TEXT NOT NULL,
            comment TEXT, changed_at TEXT NOT NULL, changed_by TEXT DEFAULT 'user');
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
    """)
    conn.commit()
    conn.close()

    db = Database(path)  # triggers the additive migration
    legacy = db.list_scans()[0]
    assert legacy.status == "success"        # defaulted, data intact
    assert legacy.project_name == "legacyproj"
    assert legacy.findings_critical == 1

    # New scans coexist with legacy rows
    db.save_scan(_record("new1", path="/new"), [])
    assert db.count_scans() == 2
    stats = db.scan_history_stats()
    assert stats["total_scans"] == 2
    # And clear-all works on the migrated database
    result = db.clear_all_history()
    assert result["scans"] == 2
    assert db.count_scans() == 0


def test_latest_scan_for_project_filters_status(db):
    db.save_scan(_record("s1", path="/p"), [])
    db.record_scan_outcome("f1", "proj", "/p", "quick",
                           "2026-01-05T00:00:00", "2026-01-05T00:00:05", 5.0, "failed", "x")
    # Default filters to successful scans only
    assert db.latest_scan_for_project("/p").scan_id == "s1"
    # Most recent regardless of outcome
    assert db.latest_scan_for_project("/p", statuses=("success", "failed",
                                                      "cancelled")).scan_id == "f1"
    assert db.latest_scan_for_project("/p", statuses=("failed",)).scan_id == "f1"


def test_activity_events_bounded(db):
    for i in range(520):
        db.log_event("TEST", f"event {i}")
    assert len(db.recent_events(limit=1000)) <= 500


def test_file_cache_roundtrip(db):
    db.update_file_cache("/p", {"a.py": {"mtime_ns": 1, "size": 10, "sha1": "x"}})
    db.update_file_cache("/p", {"b.py": {"mtime_ns": 2, "size": 20, "sha1": "y"}})
    cache = db.get_file_cache("/p")
    assert cache == {"b.py": {"mtime_ns": 2, "size": 20, "sha1": "y"}}
