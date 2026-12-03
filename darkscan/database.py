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
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from darkscan.config import DEFAULT_DB_PATH, ensure_user_dirs
from darkscan.models import DependencyFinding, Finding, FindingStatus, ScanRecord, SecretFinding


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

CREATE TABLE IF NOT EXISTS activity_events (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    ts   TEXT NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_cache (
    project_path TEXT NOT NULL,
    rel_path     TEXT NOT NULL,
    mtime_ns     INTEGER NOT NULL,
    size         INTEGER NOT NULL,
    sha1         TEXT NOT NULL,
    PRIMARY KEY (project_path, rel_path)
);
"""

# Additive, repeatable migrations applied on top of the original schema.
# Each entry: (column, ddl fragment).  The migration is idempotent — the
# column is only added when missing, so old and new databases converge.
# Both parts are hard-coded constants; before the fragments are assembled
# into DDL they are validated against the strict patterns below so the
# migration can never interpolate anything but a plain identifier and a
# known DDL fragment (defense in depth against future edits).
_ADDED_SCAN_COLUMNS = [
    ("status", "TEXT DEFAULT 'success'"),
    ("error_message", "TEXT DEFAULT ''"),
]

# SQL identifier: lowercase letters/digits/underscores, must not start with
# a digit.  DDL fragment: a type keyword plus an optional single-quoted
# literal default.
_SQL_IDENTIFIER_RE = re.compile(r"^[a-z_][a-z_0-9]*$")
_SQL_DDL_RE = re.compile(r"^[A-Z]+( DEFAULT '[A-Za-z0-9_ -]*')?$")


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
            # Repeatable additive migrations (safe on old databases).
            existing = {r["name"] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
            for col, ddl in _ADDED_SCAN_COLUMNS:
                if col not in existing:
                    # Validate the constant fragments BEFORE assembling the
                    # statement. Values are never interpolated into DDL —
                    # only whitelisted identifiers/fragments pass this check.
                    if not (_SQL_IDENTIFIER_RE.fullmatch(col)
                            and _SQL_DDL_RE.fullmatch(ddl)):
                        raise ValueError(
                            f"Refusing unsafe migration fragment: {col!r} / {ddl!r}")
                    sql = ("ALTER TABLE scans ADD COLUMN "
                           + col + " " + ddl + ";")
                    conn.execute(sql)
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
                    scanners_unavailable, report_paths, config_snapshot, notes,
                    status, error_message)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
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
                    getattr(record, "status", "success") or "success",
                    getattr(record, "error_message", "") or "",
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
            # Restore the persisted subclass so specialization fields
            # (package/installed_version, masked_value, KEV/EPSS,
            # reachability) survive the round-trip. Previously every row
            # came back as a plain Finding and the Vulnerability
            # Intelligence / Dependency pages lost their columns.
            cls = {"dependency": DependencyFinding,
                   "secret": SecretFinding}.get(data.get("category", ""), Finding)
            results.append(cls.from_dict(data))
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

    def record_scan_outcome(
        self,
        scan_id: str,
        project_name: str,
        project_path: str,
        profile: str,
        started_at: str,
        finished_at: str,
        duration_seconds: float,
        status: str,
        error_message: str = "",
    ) -> None:
        """Persist a FAILED or CANCELLED scan attempt (no findings).

        Additive in v1.1: history previously only stored successful scans,
        which made the history dashboard unable to report honest failure
        counts.  The row carries zeroed counters and status failed/cancelled.
        """
        with self.transaction() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO scans
                   (scan_id, project_name, project_path, started_at, finished_at,
                    duration_seconds, profile, files_discovered, files_analyzed,
                    files_skipped, files_failed, security_score, risk_level,
                    findings_critical, findings_high, findings_medium,
                    findings_low, findings_informational, scanners_used,
                    scanners_unavailable, report_paths, config_snapshot, notes,
                    status, error_message)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    scan_id, project_name, project_path, started_at, finished_at,
                    duration_seconds, profile, 0, 0, 0, 0, 0, "Unknown",
                    0, 0, 0, 0, 0, "", "", "", "", "", status, error_message,
                ),
            )

    def list_scans_filtered(
        self,
        search: str = "",
        project: str = "",
        profile: str = "",
        status: str = "",
        date_from: str = "",
        date_to: str = "",
        min_score: Optional[int] = None,
        max_score: Optional[int] = None,
        min_severity: str = "",
        limit: int = 200,
        offset: int = 0,
    ) -> List[ScanRecord]:
        """Filtered/paginated history listing (additive in v1.1).

        ``min_severity`` keeps scans that have at least one finding of the
        given severity rank or higher (informational < low < medium < high <
        critical).
        """
        where: List[str] = []
        args: List[Any] = []
        if search:
            where.append("(project_name LIKE ? OR project_path LIKE ? OR scan_id LIKE ?)")
            args.extend([f"%{search}%", f"%{search}%", f"%{search}%"])
        if project:
            where.append("project_name = ?")
            args.append(project)
        if profile:
            where.append("profile = ?")
            args.append(profile)
        if status:
            where.append("status = ?")
            args.append(status)
        if date_from:
            where.append("finished_at >= ?")
            args.append(date_from)
        if date_to:
            where.append("finished_at <= ?")
            args.append(date_to)
        if min_score is not None:
            where.append("security_score >= ?")
            args.append(min_score)
        if max_score is not None:
            where.append("security_score <= ?")
            args.append(max_score)
        if min_severity:
            col = {
                "informational": "findings_informational + findings_low + findings_medium + findings_high + findings_critical",
                "low": "findings_low + findings_medium + findings_high + findings_critical",
                "medium": "findings_medium + findings_high + findings_critical",
                "high": "findings_high + findings_critical",
                "critical": "findings_critical",
            }.get(min_severity)
            if col:
                where.append(f"{col} > 0")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        # The WHERE clause is assembled ONLY from the fixed literal fragments
        # above; every user-controlled value is bound via '?' parameters
        # (args).  The SQL string is built by concatenation for the same
        # reason — no value is ever formatted into the query text.
        sql = "SELECT * FROM scans" + clause + " ORDER BY finished_at DESC LIMIT ? OFFSET ?"
        with self.transaction() as conn:
            rows = conn.execute(
                sql,
                (*args, limit, offset),
            ).fetchall()
        return [ScanRecord.from_dict(dict(r)) for r in rows]

    def scan_history_stats(self) -> Dict[str, Any]:
        """Aggregate statistics for the history dashboard (additive in v1.1)."""
        with self.transaction() as conn:
            total = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
            by_status = {
                r["status"]: r["c"]
                for r in conn.execute(
                    "SELECT status, COUNT(*) c FROM scans GROUP BY status"
                ).fetchall()
            }
            latest = conn.execute(
                "SELECT * FROM scans ORDER BY finished_at DESC LIMIT 1"
            ).fetchone()
            avg = conn.execute(
                "SELECT AVG(duration_seconds) a FROM scans WHERE status = 'success'"
            ).fetchone()["a"]
            avg_score = conn.execute(
                "SELECT AVG(security_score) a FROM scans WHERE status = 'success'"
            ).fetchone()["a"]
            projects = conn.execute(
                "SELECT COUNT(DISTINCT project_name) c FROM scans"
            ).fetchone()["c"]
        return {
            "total_scans": int(total),
            "successful": int(by_status.get("success", 0)),
            "failed": int(by_status.get("failed", 0)),
            "cancelled": int(by_status.get("cancelled", 0)),
            "latest_scan": ScanRecord.from_dict(dict(latest)) if latest else None,
            "avg_duration_seconds": float(avg) if avg is not None else None,
            "avg_security_score": round(float(avg_score), 1) if avg_score is not None else None,
            "distinct_projects": int(projects),
        }

    def delete_scans(self, scan_ids: List[str]) -> int:
        """Delete specific scans with their findings and decision history."""
        if not scan_ids:
            return 0
        with self.transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                deleted = 0
                for sid in scan_ids:
                    cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (sid,))
                    deleted += cur.rowcount if cur.rowcount > 0 else 0
                    conn.execute("DELETE FROM findings WHERE scan_id = ?", (sid,))
                    conn.execute("DELETE FROM finding_decisions WHERE scan_id = ?", (sid,))
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return deleted

    def delete_scans_older_than(self, cutoff_iso: str) -> Dict[str, int]:
        """Delete scans finished before ``cutoff_iso`` (inclusive comparison
        is done by the caller).  Returns the number of deleted scans."""
        with self.transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows = conn.execute(
                    "SELECT scan_id FROM scans WHERE finished_at < ?",
                    (cutoff_iso,),
                ).fetchall()
                ids = [r["scan_id"] for r in rows]
                deleted = 0
                for sid in ids:
                    cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (sid,))
                    deleted += cur.rowcount if cur.rowcount > 0 else 0
                    conn.execute("DELETE FROM findings WHERE scan_id = ?", (sid,))
                    conn.execute("DELETE FROM finding_decisions WHERE scan_id = ?", (sid,))
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {"scans": deleted, "findings": len(ids)}

    def clear_all_history(self) -> Dict[str, int]:
        """Delete ALL scan records, their findings and decision history in a
        single transaction.  On any failure the transaction rolls back and
        the original data is preserved.

        Only scan history is touched: source projects, generated reports,
        application settings, logs and user-defined rules are NOT affected.
        """
        with self.transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                scans = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
                findings = conn.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"]
                decisions = conn.execute("SELECT COUNT(*) c FROM finding_decisions").fetchone()["c"]
                conn.execute("DELETE FROM findings")
                conn.execute("DELETE FROM finding_decisions")
                conn.execute("DELETE FROM scans")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {"scans": int(scans), "findings": int(findings), "decisions": int(decisions)}

    def latest_scan_for_project(
        self, project_path: str, statuses: tuple = ("success",)
    ) -> Optional[ScanRecord]:
        """Most recent scan of a project filtered by outcome status."""
        placeholders = ",".join("?" for _ in statuses)
        with self.transaction() as conn:
            row = conn.execute(
                f"""SELECT * FROM scans WHERE project_path = ?
                    AND status IN ({placeholders})
                    ORDER BY finished_at DESC LIMIT 1""",
                (project_path, *statuses),
            ).fetchone()
        return ScanRecord.from_dict(dict(row)) if row else None

    def list_projects(self) -> List[Dict[str, str]]:
        """Distinct scanned projects (name + path) for filter dropdowns."""
        with self.transaction() as conn:
            rows = conn.execute(
                """SELECT project_name, project_path, MAX(finished_at) last
                   FROM scans GROUP BY project_name, project_path
                   ORDER BY last DESC"""
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Dashboard aggregates (additive in v1.1)
    # ------------------------------------------------------------------

    def finding_status_counts(self) -> Dict[str, int]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) c FROM findings GROUP BY status"
            ).fetchall()
        return {r["status"]: int(r["c"]) for r in rows}

    def findings_by_scanner(self, limit: int = 12) -> List[Dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                """SELECT scanner, COUNT(*) c,
                          SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) critical,
                          SUM(CASE WHEN severity='high' THEN 1 ELSE 0 END) high
                   FROM findings GROUP BY scanner ORDER BY c DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def recent_findings(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Newest stored findings (recent-activity panel)."""
        with self.transaction() as conn:
            rows = conn.execute(
                """SELECT f.scan_id, f.title, f.severity, f.file_path, f.line_number,
                          f.scanner, f.status, f.created_at, s.project_name
                   FROM findings f LEFT JOIN scans s ON s.scan_id = f.scan_id
                   ORDER BY f.created_at DESC, f.id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def score_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Chronological security scores of successful scans."""
        with self.transaction() as conn:
            rows = conn.execute(
                """SELECT project_name, security_score, finished_at,
                          findings_critical + findings_high + findings_medium
                          + findings_low + findings_informational AS total_findings
                   FROM scans WHERE status = 'success'
                   ORDER BY finished_at ASC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Activity events (additive in v1.1)
    # ------------------------------------------------------------------

    def log_event(self, kind: str, text: str) -> None:
        """Append an application event (scan lifecycle, settings change,
        history maintenance).  Never stores secrets."""
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO activity_events (ts, kind, text) VALUES (?,?,?)",
                (_now_iso(), kind, text),
            )
            # Keep the table bounded (last 500 events).
            conn.execute(
                """DELETE FROM activity_events WHERE id NOT IN
                   (SELECT id FROM activity_events ORDER BY id DESC LIMIT 500)"""
            )

    def recent_events(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT ts, kind, text FROM activity_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # File hash cache (additive in v1.1, enables incremental scans)
    # ------------------------------------------------------------------

    def get_file_cache(self, project_path: str) -> Dict[str, Dict[str, Any]]:
        """Cached {rel_path: {mtime_ns, size, sha1}} for a project."""
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT rel_path, mtime_ns, size, sha1 FROM file_cache WHERE project_path = ?",
                (project_path,),
            ).fetchall()
        return {
            r["rel_path"]: {
                "mtime_ns": int(r["mtime_ns"]),
                "size": int(r["size"]),
                "sha1": r["sha1"],
            }
            for r in rows
        }

    def update_file_cache(self, project_path: str, entries: Dict[str, Dict[str, Any]]) -> None:
        """Replace the cache rows for a project with ``entries``."""
        with self.transaction() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM file_cache WHERE project_path = ?", (project_path,))
                for rel_path, meta in entries.items():
                    conn.execute(
                        """INSERT INTO file_cache
                           (project_path, rel_path, mtime_ns, size, sha1)
                           VALUES (?,?,?,?,?)""",
                        (
                            project_path, rel_path,
                            int(meta["mtime_ns"]), int(meta["size"]), str(meta["sha1"]),
                        ),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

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
