"""Qt-free scanning worker primitives.

The GUI uses :class:`darkscan.utils.workers.ScanWorker` (a QThread/QObject)
which delegates the actual scanning work to
:func:`darkscan.utils.workers.run_scan_pipeline`. Keeping the pipeline
Qt-free means it can be tested with plain pytest without a display.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from darkscan.config import (
    PROFILE_ENGINES,
    Settings,
    ensure_user_dirs,
)
from darkscan.database import Database, generate_scan_id
from darkscan.models import Finding, ScanRecord
from darkscan.scanner.scoring import compute_score, risk_band_for
from darkscan.utils.logger import get_logger

log = get_logger()


# ---------------------------------------------------------------------------
# Progress reporting
# ---------------------------------------------------------------------------

@dataclass
class ScanProgress:
    phase: str = "idle"
    files_discovered: int = 0
    files_analyzed: int = 0
    files_skipped: int = 0
    files_failed: int = 0
    current_file: str = ""
    current_engine: str = ""
    percent: float = 0.0
    elapsed_seconds: float = 0.0
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase": self.phase,
            "files_discovered": self.files_discovered,
            "files_analyzed": self.files_analyzed,
            "files_skipped": self.files_skipped,
            "files_failed": self.files_failed,
            "current_file": self.current_file,
            "current_engine": self.current_engine,
            "percent": self.percent,
            "elapsed_seconds": self.elapsed_seconds,
            "message": self.message,
        }


ProgressCallback = Callable[[ScanProgress], None]


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

@dataclass
class ScanResult:
    scan_id: str
    record: ScanRecord
    findings: List[Finding]
    dependencies: List[Finding] = field(default_factory=list)
    secrets: List[Finding] = field(default_factory=list)
    scanner_statuses: Dict[str, str] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "record": self.record.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "scanner_statuses": self.scanner_statuses,
            "error": self.error,
        }


class CancelledError(Exception):
    pass


class ScanContext:
    """Holds the cancellation flag for a running scan.

    The GUI sets ``cancel()`` from any thread; the pipeline checks
    ``cancelled`` periodically and raises :class:`CancelledError`.
    """

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def check(self) -> None:
        if self.cancelled:
            raise CancelledError()


def run_scan_pipeline(
    project_path: str,
    settings: Settings,
    profile: str,
    *,
    progress: Optional[ProgressCallback] = None,
    cancel: Optional[ScanContext] = None,
    db: Optional[Database] = None,
) -> ScanResult:
    """Run the full scanning pipeline.

    This function is Qt-free and fully testable.
    """
    ensure_user_dirs()
    db = db or Database(settings.db_path)
    started = time.time()
    started_iso = datetime.now(timezone.utc).isoformat()
    scan_id = generate_scan_id()

    engines = PROFILE_ENGINES.get(profile, PROFILE_ENGINES["standard"])
    project = Path(project_path).expanduser().resolve(strict=False)
    project_name = project.name or "project"

    prog = ScanProgress(phase="file_discovery", message="Discovering files…")

    def emit():
        prog.elapsed_seconds = time.time() - started
        if progress:
            try:
                progress(prog)
            except Exception:
                pass

    emit()

    # --- File discovery -------------------------------------------------
    from darkscan.scanner.file_discovery import discover_files

    try:
        files = discover_files(
            root=project,
            excluded_dirs=set(settings.excluded_dirs),
            excluded_extensions=set(settings.excluded_extensions),
            max_file_size_mb=settings.max_file_size_mb,
            follow_symlinks=settings.follow_symlinks,
        )
    except Exception as exc:
        log.exception("file discovery failed")
        return ScanResult(
            scan_id=scan_id,
            record=_empty_record(scan_id, project_name, project_path, profile, started, started_iso),
            findings=[],
            error=f"File discovery failed: {exc}",
        )

    prog.files_discovered = len(files)
    prog.message = f"Discovered {len(files)} files"
    emit()

    if cancel:
        cancel.check()

    findings: List[Finding] = []
    deps: List[Finding] = []
    secrets: List[Finding] = []
    scanner_statuses: Dict[str, str] = {}

    # --- Built-in engines ----------------------------------------------
    def run_builtin(name: str, fn: Callable[[List[Path]], List[Finding]]) -> None:
        if not engines.get(name):
            scanner_statuses[name] = "disabled"
            return
        prog.current_engine = name
        prog.phase = name
        prog.message = f"Running {name}…"
        emit()
        try:
            results = fn(files)
            findings.extend(results)
            scanner_statuses[name] = f"ok ({len(results)} findings)"
        except CancelledError:
            raise
        except Exception as exc:
            log.exception("%s failed", name)
            scanner_statuses[name] = f"error: {exc}"
        else:
            if cancel:
                cancel.check()

    from darkscan.scanner import (
        bug_detection,
        secret_scanner,
        vulnerability_detection,
        dependency_scanner,
        static_analysis,
    )

    if engines.get("static_analysis"):
        run_builtin("static_analysis", lambda fs: static_analysis.analyze(fs, project, settings))
    if engines.get("bug_detection"):
        run_builtin("bug_detection", lambda fs: bug_detection.analyze(fs, project, settings))
    if engines.get("vulnerability_detection"):
        run_builtin("vulnerability_detection", lambda fs: vulnerability_detection.analyze(fs, project, settings, deep=(profile == "deep")))
    if engines.get("secret_scanner"):
        run_builtin("secret_scanner", lambda fs: secret_scanner.analyze(fs, project, settings, deep=(profile == "deep")))
        secrets = [f for f in findings if f.category == "secret"]
    if engines.get("dependency_scanner"):
        run_builtin("dependency_scanner", lambda fs: dependency_scanner.analyze(fs, project, settings, online=settings.enable_internet_checks))
        deps = [f for f in findings if f.category == "dependency"]

    # --- External integrations -----------------------------------------
    from darkscan.integrations import (
        bandit as integ_bandit,
        eslint as integ_eslint,
        gitleaks as integ_gitleaks,
        osv as integ_osv,
        ruff as integ_ruff,
        semgrep as integ_semgrep,
    )

    def run_integration(name: str, fn: Callable[[Path], List[Finding]]) -> None:
        key = f"integrations_{name}"
        if not engines.get(key):
            scanner_statuses[name] = "disabled"
            return
        prog.current_engine = name
        prog.phase = name
        prog.message = f"Running {name}…"
        emit()
        try:
            results = fn(project)
            findings.extend(results)
            scanner_statuses[name] = f"ok ({len(results)} findings)"
        except CancelledError:
            raise
        except Exception as exc:
            log.exception("%s failed", name)
            scanner_statuses[name] = f"error: {exc}"
        else:
            if cancel:
                cancel.check()

    if engines.get("integrations_bandit"):
        run_integration("bandit", lambda root: integ_bandit.run(root, settings))
    if engines.get("integrations_ruff"):
        run_integration("ruff", lambda root: integ_ruff.run(root, settings))
    if engines.get("integrations_semgrep"):
        run_integration("semgrep", lambda root: integ_semgrep.run(root, settings))
    if engines.get("integrations_eslint"):
        run_integration("eslint", lambda root: integ_eslint.run(root, settings))
    if engines.get("integrations_gitleaks"):
        run_integration("gitleaks", lambda root: integ_gitleaks.run(root, settings))
    if engines.get("integrations_osv"):
        run_integration("osv", lambda root: integ_osv.run(root, settings, online=settings.enable_internet_checks))

    # --- Post-processing: OWASP/CWE mapping already embedded by detectors
    prog.phase = "scoring"
    prog.message = "Computing security score…"
    prog.percent = 95.0
    emit()

    # Deduplicate by fingerprint, preferring higher severity.
    findings = _dedup_findings(findings)

    score, breakdown = compute_score(findings)
    risk = risk_band_for(score)

    # Counts
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    scanners_used = ",".join(k for k, v in scanner_statuses.items() if v.startswith("ok"))
    scanners_unavailable = ",".join(k for k, v in scanner_statuses.items() if "error" in v or v == "disabled")

    record = ScanRecord(
        scan_id=scan_id,
        project_name=project_name,
        project_path=str(project),
        started_at=started_iso,
        finished_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=time.time() - started,
        profile=profile,
        files_discovered=prog.files_discovered,
        files_analyzed=prog.files_analyzed,
        files_skipped=prog.files_skipped,
        files_failed=prog.files_failed,
        security_score=score,
        risk_level=risk,
        findings_critical=counts["critical"],
        findings_high=counts["high"],
        findings_medium=counts["medium"],
        findings_low=counts["low"],
        findings_informational=counts["informational"],
        scanners_used=scanners_used,
        scanners_unavailable=scanners_unavailable,
        report_paths="{}",
        config_snapshot="",
        notes="",
    )

    try:
        db.save_scan(record, findings)
    except Exception:
        log.exception("failed to persist scan")

    prog.phase = "done"
    prog.percent = 100.0
    prog.message = "Scan complete"
    emit()

    return ScanResult(
        scan_id=scan_id,
        record=record,
        findings=findings,
        dependencies=deps,
        secrets=secrets,
        scanner_statuses=scanner_statuses,
    )


def _dedup_findings(findings: List[Finding]) -> List[Finding]:
    """De-duplicate findings by fingerprint, keeping the highest severity."""
    by_fp: Dict[str, Finding] = {}
    for f in findings:
        existing = by_fp.get(f.fingerprint)
        if existing is None or f.severity.rank > existing.severity.rank:
            by_fp[f.fingerprint] = f
    return list(by_fp.values())


def _empty_record(scan_id, project_name, project_path, profile, started_ts, started_iso) -> ScanRecord:
    return ScanRecord(
        scan_id=scan_id,
        project_name=project_name,
        project_path=str(project_path),
        started_at=started_iso,
        finished_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=time.time() - started_ts,
        profile=profile,
        files_discovered=0,
        files_analyzed=0,
        files_skipped=0,
        files_failed=0,
        security_score=0,
        risk_level="Unknown",
    )
