"""Backward-compatibility tests: old databases, old settings dicts and old
findings must keep working after the upgrade — no data is discarded."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from darkscan.config import Settings
from darkscan.database import Database, generate_scan_id
from darkscan.models import Finding, ScanRecord


ORIG_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id              TEXT PRIMARY KEY,
    project_name         TEXT NOT NULL,
    project_path         TEXT NOT NULL,
    started_at           TEXT NOT NULL,
    finished_at          TEXT NOT NULL,
    duration_seconds     REAL NOT NULL,
    profile              TEXT NOT NULL,
    files_discovered     INTEGER NOT NULL,
    files_analyzed       INTEGER NOT NULL,
    files_skipped        INTEGER NOT NULL,
    files_failed         INTEGER NOT NULL,
    security_score       INTEGER NOT NULL,
    risk_level           TEXT NOT NULL,
    findings_critical    INTEGER DEFAULT 0,
    findings_high        INTEGER DEFAULT 0,
    findings_medium      INTEGER DEFAULT 0,
    findings_low         INTEGER DEFAULT 0,
    findings_informational INTEGER DEFAULT 0,
    scanners_used        TEXT DEFAULT '',
    scanners_unavailable TEXT DEFAULT '',
    report_paths         TEXT DEFAULT '',
    config_snapshot      TEXT DEFAULT '',
    notes                TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS findings (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id              TEXT NOT NULL,
    fingerprint          TEXT NOT NULL,
    title                TEXT NOT NULL,
    severity             TEXT NOT NULL,
    confidence           TEXT NOT NULL,
    file_path            TEXT NOT NULL,
    line_number          INTEGER DEFAULT 0,
    scanner              TEXT NOT NULL,
    category             TEXT DEFAULT '',
    cwe                  TEXT DEFAULT '',
    owasp                TEXT DEFAULT '',
    cve                  TEXT DEFAULT '',
    status               TEXT DEFAULT 'open',
    comment              TEXT DEFAULT '',
    data                 TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS finding_decisions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    old_status  TEXT,
    new_status  TEXT NOT NULL,
    comment     TEXT,
    changed_at  TEXT NOT NULL,
    changed_by  TEXT DEFAULT 'user'
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


def _seed_old_database(path: Path) -> str:
    """Create a database using the ORIGINAL schema and insert one scan with
    one finding whose JSON data has NO new fields (no rule_id etc.)."""
    scan_id = generate_scan_id()
    conn = sqlite3.connect(str(path))
    conn.executescript(ORIG_SCHEMA)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO scans (scan_id, project_name, project_path, started_at, finished_at,"
        " duration_seconds, profile, files_discovered, files_analyzed, files_skipped,"
        " files_failed, security_score, risk_level)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (scan_id, "legacy-project", "/tmp/legacy", now, now, 1.0, "standard",
         5, 5, 0, 0, 70, "Moderate"),
    )
    legacy_finding = {
        # Deliberately WITHOUT the new fields (rule_id, known_exploited, ...)
        "title": "Legacy SQL injection",
        "description": "old finding data",
        "file_path": "app/db.py",
        "line_number": 10,
        "code_snippet": "",
        "severity": "high",
        "confidence": "medium",
        "scanner": "vulnerability_detection",
        "category": "security",
        "cwe": "CWE-89",
        "owasp": "",
        "cve": "",
        "status": "open",
        "comment": "",
        "fingerprint": "abcdef0123456789",
    }
    conn.execute(
        "INSERT INTO findings (scan_id, fingerprint, title, severity, confidence, file_path,"
        " line_number, scanner, category, cwe, owasp, cve, status, comment, data, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (scan_id, "abcdef0123456789", "Legacy SQL injection", "high", "medium",
         "app/db.py", 10, "vulnerability_detection", "security", "CWE-89", "", "",
         "open", "", json.dumps(legacy_finding), now),
    )
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?)",
        ("settings", json.dumps({"theme": "darkscan-dark", "max_workers": 2})),
    )
    conn.commit()
    conn.close()
    return scan_id


def test_old_database_opens_and_loads(tmp_path):
    db_path = tmp_path / "legacy.db"
    scan_id = _seed_old_database(db_path)

    db = Database(str(db_path))  # the upgraded code must open it without migration
    scans = db.list_scans()
    assert len(scans) == 1
    assert scans[0].project_name == "legacy-project"

    findings = db.get_findings(scan_id)
    assert len(findings) == 1
    f = findings[0]
    assert f.title == "Legacy SQL injection"
    assert f.severity.value == "high"
    # New fields default cleanly on legacy rows.
    assert f.rule_id == ""
    assert f.status.value == "open"


def test_old_database_accepts_new_scan(tmp_path):
    db_path = tmp_path / "legacy.db"
    scan_id = _seed_old_database(db_path)
    db = Database(str(db_path))
    record = ScanRecord(
        scan_id=generate_scan_id(),
        project_name="new-scan",
        project_path="/tmp/new",
        started_at=datetime.now(timezone.utc).isoformat(),
        finished_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=0.5,
        profile="quick",
        files_discovered=1,
        files_analyzed=1,
        files_skipped=0,
        files_failed=0,
        security_score=95,
        risk_level="Low",
    )
    finding = Finding(title="new finding", description="d", file_path="a.py", line_number=1)
    db.save_scan(record, [finding])
    assert len(db.list_scans()) == 2
    # The legacy scan is untouched.
    legacy = [s for s in db.list_scans() if s.project_name == "legacy-project"]
    assert legacy and legacy[0].scan_id == scan_id
    assert len(db.get_findings(scan_id)) == 1


def test_settings_from_dict_ignores_new_keys_and_defaults():
    s = Settings.from_dict({"theme": "darkscan-dark", "max_workers": 2, "bogus_key": 1})
    assert s.max_workers == 2
    assert s.ai_provider == ""          # new field -> default (AI disabled)
    assert s.security_gate == "none"
    assert not hasattr(s, "bogus_key")


def test_fingerprint_is_stable_for_legacy_findings():
    f1 = Finding(title="SQLi", description="d", file_path="app/db.py", line_number=10,
                 scanner="vulnerability_detection")
    f2 = Finding(title="SQLi", description="d", file_path="app/db.py", line_number=10,
                 scanner="vulnerability_detection")
    assert f1.fingerprint == f2.fingerprint
    assert len(f1.fingerprint) == 16


def test_moved_code_changes_fingerprint_but_keeps_context(tmp_path):
    f_at_10 = Finding(title="SQLi", description="d", file_path="app/db.py", line_number=10,
                      scanner="vulnerability_detection", cwe="CWE-89",
                      code_snippet=">>  10: cur.execute(q)")
    f_at_42 = Finding(title="SQLi", description="d", file_path="app/db.py", line_number=42,
                      scanner="vulnerability_detection", cwe="CWE-89",
                      code_snippet=">>  42: cur.execute(q)")
    assert f_at_10.fingerprint != f_at_42.fingerprint
    assert f_at_10.context_fingerprint == f_at_42.context_fingerprint, \
        "the same rule + content at a different line must correlate as 'moved'"
