"""SQLite persistence layer for DARKSCAN.

Schema:
  scans            - one row per completed scan
  findings         - one row per finding (JSON blob for full data)
  finding_decisions- per-finding status / comment history (audit trail)
  settings         - key/value application settings

The database is intentionally simple and uses parameterized queries
everywhere. We never store raw secret values — the masking happens at
finding-construction time in :mod:`darkscan.models`.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from darkscan.config import DEFAULT_DB_PATH, ensure_user_dirs
from darkscan.models import Finding, FindingStatus, ScanRecord


_SCHEMA = """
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

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);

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


class Database:
    """Thread-safe wrapper around a sqlite3 connection.

    Each :meth:`transaction` opens a fresh connection so we never share a
    connection across threads (which sqlite3 forbids by default).
    """

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = str(path or DEFAULT_DB_PATH)
        ensure_user_dirs()
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.transaction() as conn:
            conn.executescript(_SCHEMA)
            conn.commit()

    # ------------------------------------------------------------------
    # Scans
    # ------------------------------------------------------------------

    def save_scan(self, record: ScanRecord, findings: List[Finding]) -> None:
        """Persist a scan record and all its findings atomically."""
        now = _now_iso()
        with self.transaction() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO scans
                   (scan_id, project_name, project_path, started_at, finished_at,
                    duration_seconds, profile, files_discovered, files_analyzed,
                    files_skipped, files_failed, security_score, risk_level,
                    findings_critical, findings_high, findings_medium,
                    findings_low, findings_informational, scanners_used,
                    scanners_unavailable, report_paths, config_snapshot, notes)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    record.scan_id,
                    record.project_name,
                    record.project_path,
                    record.started_at,
                    record.finished_at,
                    record.duration_seconds,
                    record.profile,
                    record.files_discovered,
                    record.files_analyzed,
                    record.files_skipped,
                    record.files_failed,
                    record.security_score,
                    record.risk_level,
                    record.findings_critical,
                    record.findings_high,
                    record.findings_medium,
                    record.findings_low,
                    record.findings_informational,
                    record.scanners_used,
                    record.scanners_unavailable,
                    record.report_paths,
                    record.config_snapshot,
                    record.notes,
                ),
            )
            # Replace existing findings for this scan id (idempotent).
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (record.scan_id,))
            for f in findings:
                conn.execute(
                    """INSERT INTO findings
                       (scan_id, fingerprint, title, severity, confidence,
                        file_path, line_number, scanner, category, cwe, owasp,
                        cve, status, comment, data, created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        record.scan_id,
                        f.fingerprint,
                        f.title,
                        f.severity.value,
                        f.confidence.value,
                        f.file_path,
                        f.line_number,
                        f.scanner,
                        f.category,
                        f.cwe,
                        f.owasp,
                        f.cve,
                        f.status.value,
                        f.comment,
                        json.dumps(f.to_dict()),
                        now,
                    ),
                )

    def list_scans(self, limit: int = 200, search: str = "") -> List[ScanRecord]:
        with self.transaction() as conn:
            if search:
                rows = conn.execute(
                    """SELECT * FROM scans
                       WHERE project_name LIKE ? OR project_path LIKE ?
                       ORDER BY finished_at DESC LIMIT ?""",
                    (f"%{search}%", f"%{search}%", limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scans ORDER BY finished_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [ScanRecord.from_dict(dict(r)) for r in rows]

    def get_scan(self, scan_id: str) -> Optional[ScanRecord]:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        return ScanRecord.from_dict(dict(row)) if row else None

    def get_findings(self, scan_id: str) -> List[Finding]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT data, status, comment FROM findings WHERE scan_id = ?",
                (scan_id,),
            ).fetchall()
        results: List[Finding] = []
        for r in rows:
            data = json.loads(r["data"])
            data["status"] = r["status"]
            data["comment"] = r["comment"]
            results.append(Finding.from_dict(data))
        return results

    def delete_scan(self, scan_id: str) -> None:
        """Delete a scan record and its findings. NEVER touches source files."""
        with self.transaction() as conn:
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM finding_decisions WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))

    def count_scans(self) -> int:
        with self.transaction() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()
        return int(row["c"])

    # ------------------------------------------------------------------
    # Finding decisions (false-positive / accepted-risk management)
    # ------------------------------------------------------------------

    def update_finding_status(
        self,
        scan_id: str,
        fingerprint: str,
        new_status: FindingStatus,
        comment: str = "",
        changed_by: str = "user",
    ) -> None:
        now = _now_iso()
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT status FROM findings WHERE scan_id=? AND fingerprint=?",
                (scan_id, fingerprint),
            ).fetchone()
            old = row["status"] if row else None
            conn.execute(
                """UPDATE findings SET status=?, comment=? WHERE scan_id=? AND fingerprint=?""",
                (new_status.value, comment, scan_id, fingerprint),
            )
            conn.execute(
                """INSERT INTO finding_decisions
                   (scan_id, fingerprint, old_status, new_status, comment, changed_at, changed_by)
                   VALUES (?,?,?,?,?,?,?)""",
                (scan_id, fingerprint, old, new_status.value, comment, now, changed_by),
            )

    def finding_history(self, scan_id: str, fingerprint: str) -> List[Dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                """SELECT * FROM finding_decisions
                   WHERE scan_id=? AND fingerprint=? ORDER BY changed_at ASC""",
                (scan_id, fingerprint),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Settings persistence
    # ------------------------------------------------------------------

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT value FROM settings WHERE key=?", (key,)
            ).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except Exception:
            return row["value"]

    def set_setting(self, key: str, value: Any) -> None:
        payload = json.dumps(value)
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                (key, payload),
            )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def generate_scan_id() -> str:
    return uuid.uuid4().hex
