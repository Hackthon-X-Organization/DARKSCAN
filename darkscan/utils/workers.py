"""Qt-free scanning worker primitives.

The GUI uses :class:`darkscan.utils.workers.ScanWorker` (a QThread/QObject)
which delegates the actual scanning work to
:func:`darkscan.utils.workers.run_scan_pipeline`. Keeping the pipeline
Qt-free means it can be tested with plain pytest without a display.

Reliability guarantees enforced here:
  - ``settings.scan_timeout_seconds`` is a HARD deadline for the whole scan.
  - Cancelling a scan also terminates external subprocesses.
  - One corrupted file or failed engine never crashes the scan; engine status
    is recorded accurately.
  - File counters (discovered/analyzed/skipped/failed) are real counts.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from darkscan.config import (
    PROFILE_ENGINES,
    Settings,
    ensure_user_dirs,
)
from darkscan.database import Database, generate_scan_id
from darkscan.models import Finding, ScanRecord
from darkscan.scanner.scoring import compute_score, risk_band_for
from darkscan.utils.helpers import terminate_active_subprocesses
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
    """Raised when the user cancels a scan. Carries a friendly message so
    GUI error dialogs never show an empty string."""

    def __init__(self, message: str = "Scan cancelled by user.") -> None:
        super().__init__(message)
        self.message = message


class ScanTimeoutError(Exception):
    """Raised when a scan exceeds ``settings.scan_timeout_seconds``."""

    def __init__(self, message: str = "") -> None:
        if not message:
            message = "Scan timed out."
        super().__init__(message)
        self.message = message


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
    """Run the full scanning pipeline (wrapper).

    Additive in v1.1: FAILED and CANCELLED attempts are now recorded in the
    history database (with the error text) so the history dashboard reports
    honest outcome counts.  The exception is always re-raised exactly as
    before, so existing callers behave unchanged.

    Reliability behavior:
      - Hard deadline: if the scan exceeds ``settings.scan_timeout_seconds``
        a :class:`ScanTimeoutError` is raised and all active subprocesses are
        terminated.
      - Cancellation is checked between files and between engines; active
        external subprocesses are terminated on cancel.
      - Findings from every engine are scrubbed against known raw secret
        values before persistence (no credential can leak via a snippet).
    """
    ensure_user_dirs()
    db = db or Database(settings.db_path)
    started = time.time()
    started_iso = datetime.now(timezone.utc).isoformat()
    scan_id = generate_scan_id()
    _project = Path(project_path).expanduser().resolve(strict=False)
    try:
        return _run_pipeline_inner(
            project_path, settings, profile,
            progress=progress, cancel=cancel, db=db,
            scan_id=scan_id, started=started, started_iso=started_iso,
        )
    except CancelledError as exc:
        _record_outcome(db, scan_id, _project, profile, started, started_iso,
                        "cancelled", str(exc.message))
        raise
    except ScanTimeoutError as exc:
        _record_outcome(db, scan_id, _project, profile, started, started_iso,
                        "failed", str(exc.message))
        raise
    except Exception as exc:  # unexpected pipeline failure
        _record_outcome(db, scan_id, _project, profile, started, started_iso,
                        "failed", str(exc))
        raise


def _record_outcome(db, scan_id, project, profile, started, started_iso,
                    status: str, message: str) -> None:
    """Persist a failed/cancelled attempt (best effort, never masks the
    original error)."""
    try:
        db.record_scan_outcome(
            scan_id=scan_id,
            project_name=project.name or "project",
            project_path=str(project),
            profile=profile,
            started_at=started_iso,
            finished_at=datetime.now(timezone.utc).isoformat(),
            duration_seconds=time.time() - started,
            status=status,
            error_message=(message or "")[:500],
        )
    except Exception:
        log.exception("could not record scan outcome (%s)", status)


def _file_changed(path: Path, project: Path, cache: Dict[str, Dict[str, Any]]) -> bool:
    """True when ``path`` is not in the hash cache or its mtime/size changed.

    The cache is keyed by project-relative paths (forward slashes), matching
    the format used by the detection engines.
    """
    try:
        stat = path.stat()
    except OSError:
        return True
    try:
        rel = str(path.resolve().relative_to(project)).replace("\\", "/")
    except (ValueError, OSError):
        rel = str(path).replace("\\", "/")
    entry = cache.get(rel)
    if entry is None:
        return True
    return (
        entry.get("mtime_ns") != stat.st_mtime_ns
        or entry.get("size") != stat.st_size
    )


def _run_pipeline_inner(
    project_path: str,
    settings: Settings,
    profile: str,
    *,
    progress: Optional[ProgressCallback] = None,
    cancel: Optional[ScanContext] = None,
    db: Database,
    scan_id: str,
    started: float,
    started_iso: str,
) -> ScanResult:

    def _check_deadline_and_cancel() -> None:
        # Called between files and between engines.
        if cancel and cancel.cancelled:
            terminate_active_subprocesses()
            raise CancelledError()
        if time.time() > deadline:
            terminate_active_subprocesses()
            raise ScanTimeoutError(
                f"Scan exceeded the configured timeout of {settings.scan_timeout_seconds}s "
                "(settings.scan_timeout_seconds). All active tools were stopped."
            )

    engines = PROFILE_ENGINES.get(profile, PROFILE_ENGINES["standard"])
    project = Path(project_path).expanduser().resolve(strict=False)
    project_name = project.name or "project"
    deadline = started + max(30, int(settings.scan_timeout_seconds))

    prog = ScanProgress(phase="file_discovery", message="Discovering files…")

    # Ordered list of enabled engine names, used for smooth percent progress.
    enabled_engine_order = [
        "static_analysis", "bug_detection", "vulnerability_detection",
        "secret_scanner", "taint_analysis", "dependency_scanner",
        "container_checks", "iac_checks", "custom_rules",
        "bandit", "ruff", "semgrep", "eslint", "gitleaks", "osv",
        "git_history",
    ]
    enabled_engine_order = [
        n for n in enabled_engine_order
        if engines.get(n) or engines.get(f"integrations_{n}")
        or (n == "git_history" and engines.get("secret_git_history"))
    ]
    engine_slice = 88.0 / max(1, len(enabled_engine_order))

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

    # --- Incremental scanning (opt-in; additive in v1.1) ----------------
    # Per-file engines (static, bug, vulnerability, secret) re-analyze only
    # files whose mtime/size changed since the previous successful scan of
    # the SAME project path; their findings for unchanged files are carried
    # over.  Cross-file engines (taint, dependency, container, IaC, custom
    # rules, external tools) always see the full file set so project-wide
    # analysis stays correct.  Deep scans ignore incremental mode.
    incremental = False
    changed_files: List[Path] = files
    carried_over: List[Finding] = []
    per_file_engines = {"static_analysis", "bug_detection",
                        "vulnerability_detection", "secret_scanner"}
    if getattr(settings, "incremental_scans", False) and profile != "deep":
        try:
            prev = db.latest_scan_for_project(str(project), statuses=("success",))
            if prev is not None:
                cache = db.get_file_cache(str(project))
                if cache:
                    changed_files = [
                        p for p in files if _file_changed(p, project, cache)
                    ]
                    if len(changed_files) < len(files):
                        incremental = True
                        unchanged_rels = {
                            str(p.resolve().relative_to(project)).replace("\\", "/")
                            for p in files if p not in set(changed_files)
                        }
                        for pf in db.get_findings(prev.scan_id):
                            if pf.scanner not in per_file_engines:
                                continue
                            rel = (pf.file_path or "").replace("\\", "/")
                            if rel in unchanged_rels:
                                carried_over.append(pf)
                        prog.message = (
                            f"Incremental: {len(changed_files)} of {len(files)} files changed"
                        )
        except Exception as exc:
            log.warning("incremental scan setup failed, falling back to full scan: %s", exc)
            incremental = False
            changed_files = files
            carried_over = []
    findings: List[Finding] = list(carried_over)
    scanner_statuses: Dict[str, str] = {}
    # Real per-file counters, deduplicated across engines (a file analyzed by
    # several engines is still ONE analyzed file).
    analyzed_files: Set[Path] = set()
    skipped_files: Set[Path] = set()
    failed_files: Set[Path] = set()

    def _engine_progress_base(name: str) -> float:
        try:
            idx = enabled_engine_order.index(name)
        except ValueError:
            return 0.0
        return 5.0 + idx * engine_slice

    def make_on_file(name: str) -> Callable[[Path, str], None]:
        """Per-file hook passed to the built-in engines: keeps counters and
        percent accurate, checks cancellation/timeout between files."""
        base = _engine_progress_base(name)
        last_emit = [0.0]  # throttle state — see comment below

        def on_file(path: Path, status: str) -> None:
            if status == "ok":
                analyzed_files.add(path)
            elif status == "skipped":
                skipped_files.add(path)
            else:
                failed_files.add(path)
            prog.files_analyzed = len(analyzed_files)
            prog.files_skipped = len(skipped_files)
            prog.files_failed = len(failed_files)
            prog.current_file = str(path)
            done = len(analyzed_files) + len(skipped_files) + len(failed_files)
            if files:
                prog.percent = min(base + engine_slice * 0.95,
                                   base + engine_slice * done / max(1, len(files)))
            # Throttle progress signals to ~10 Hz. Emitting one queued GUI
            # event per analyzed file flooded the main-thread event loop on
            # large projects (visible UI lag during scans).
            now = time.time()
            if now - last_emit[0] >= 0.1 or done == len(files):
                last_emit[0] = now
                emit()
            _check_deadline_and_cancel()

        return on_file

    # --- Built-in engines ----------------------------------------------
    def run_builtin(name: str, fn: Callable[[List[Path]], List[Finding]],
                    file_subset: Optional[List[Path]] = None) -> None:
        if not engines.get(name):
            scanner_statuses[name] = "disabled"
            return
        prog.current_engine = name
        prog.phase = name
        prog.message = f"Running {name}…"
        prog.percent = _engine_progress_base(name)
        emit()
        try:
            results = fn(file_subset if file_subset is not None else files)
            findings.extend(results)
            scanner_statuses[name] = f"ok ({len(results)} findings)"
        except (CancelledError, ScanTimeoutError):
            raise
        except Exception as exc:
            log.exception("%s failed", name)
            scanner_statuses[name] = f"error: {exc}"
        else:
            _check_deadline_and_cancel()
        prog.percent = min(_engine_progress_base(name) + engine_slice, 93.0)
        emit()

    from darkscan.scanner import (
        bug_detection,
        secret_scanner,
        taint_analysis,
        vulnerability_detection,
        dependency_scanner,
        static_analysis,
    )

    def _per_file_list() -> List[Path]:
        """File list for per-file engines (changed-only in incremental mode)."""
        return changed_files if incremental else files

    if engines.get("static_analysis"):
        run_builtin("static_analysis",
                    lambda fs: static_analysis.analyze(fs, project, settings, on_file=make_on_file("static_analysis")),
                    file_subset=_per_file_list())
    if engines.get("bug_detection"):
        run_builtin("bug_detection",
                    lambda fs: bug_detection.analyze(fs, project, settings, on_file=make_on_file("bug_detection")),
                    file_subset=_per_file_list())
    if engines.get("vulnerability_detection"):
        run_builtin("vulnerability_detection",
                    lambda fs: vulnerability_detection.analyze(fs, project, settings, deep=(profile == "deep"),
                                                               on_file=make_on_file("vulnerability_detection")),
                    file_subset=_per_file_list())
    if engines.get("secret_scanner"):
        run_builtin("secret_scanner",
                    lambda fs: secret_scanner.analyze(fs, project, settings, deep=(profile == "deep"),
                                                      on_file=make_on_file("secret_scanner")),
                    file_subset=_per_file_list())
    if engines.get("taint_analysis"):
        run_builtin("taint_analysis",
                    lambda fs: taint_analysis.analyze(fs, project, settings, on_file=make_on_file("taint_analysis")))
    if engines.get("dependency_scanner"):
        run_builtin("dependency_scanner",
                    lambda fs: dependency_scanner.analyze(fs, project, settings,
                                                          online=settings.enable_internet_checks,
                                                          on_file=make_on_file("dependency_scanner")))

    # --- Container / IaC checks (additive in v1.1) -----------------------
    from darkscan.scanner import container_security, iac_security

    if engines.get("container_checks"):
        run_builtin("container_checks",
                    lambda fs: container_security.analyze(fs, project, settings,
                                                          on_file=make_on_file("container_checks")))
    if engines.get("iac_checks"):
        run_builtin("iac_checks",
                    lambda fs: iac_security.analyze(fs, project, settings,
                                                    on_file=make_on_file("iac_checks")))

    # --- Custom user rules (additive in v1.1) ----------------------------
    if engines.get("custom_rules"):
        from darkscan.scanner import rules_engine
        run_builtin("custom_rules",
                    lambda fs: rules_engine.run_custom_rules(fs, project, settings,
                                                             on_file=make_on_file("custom_rules")))

    # --- External integrations -----------------------------------------
    from darkscan.integrations import (
        bandit as integ_bandit,
        eslint as integ_eslint,
        gitleaks as integ_gitleaks,
        osv as integ_osv,
        ruff as integ_ruff,
        semgrep as integ_semgrep,
    )

    def run_integration(name: str, fn: Callable[[Path], List[Finding]], key: Optional[str] = None) -> None:
        key = key or f"integrations_{name}"
        if not engines.get(key):
            scanner_statuses[name] = "disabled"
            return
        prog.current_engine = name
        prog.phase = name
        prog.message = f"Running {name}…"
        prog.percent = _engine_progress_base(name)
        emit()
        try:
            results = fn(project)
            findings.extend(results)
            scanner_statuses[name] = f"ok ({len(results)} findings)"
        except (CancelledError, ScanTimeoutError):
            raise
        except Exception as exc:
            log.exception("%s failed", name)
            scanner_statuses[name] = f"error: {exc}"
        else:
            _check_deadline_and_cancel()
        prog.percent = min(_engine_progress_base(name) + engine_slice, 93.0)
        emit()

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
        # Fix (was a TypeError): osv.run() takes (root, settings); the online
        # OSV/KEV/EPSS path runs inside dependency_scanner.analyze(online=...).
        run_integration("osv", lambda root: integ_osv.run(root, settings))

    # --- Git history secret scanning (optional; git may be absent) ------
    if engines.get("secret_git_history"):
        from darkscan.scanner import git_history
        run_integration(
            "git_history",
            lambda root: git_history.analyze(root, settings,
                                             cancel_event=cancel._event if cancel else None),
            key="secret_git_history",
        )

    # --- Pipeline-wide secret scrubbing ----------------------------------
    # Before anything is persisted, mask every known raw secret in every
    # finding's snippet/description (covers ALL engines, including regex
    # engines whose snippets can embed a hardcoded credential verbatim).
    prog.phase = "secret_scrub"
    prog.message = "Masking secrets in all findings…"
    prog.percent = 93.0
    emit()
    try:
        if engines.get("secret_scanner"):
            raw_map = secret_scanner.collect_raw_secrets(files, project, settings, deep=(profile == "deep"))
            secret_scanner.scrub_findings(findings, raw_map, project)
    except Exception as exc:
        # Never fail the scan for scrubbing, but be loud in the log.
        log.warning("secret scrubbing failed: %s", exc)

    # --- Dependency reachability (additive in v1.1) ----------------------
    try:
        from darkscan.scanner import reachability as _reachability

        enriched = _reachability.analyze_reachability(findings, files, settings)
        if enriched:
            prog.message = f"Reachability: {enriched} dependency finding(s) analyzed"
            emit()
    except Exception as exc:
        log.warning("reachability analysis failed: %s", exc)

    # --- Post-processing: dedup, consolidation, scoring ------------------
    prog.phase = "scoring"
    prog.message = "Computing security score…"
    prog.percent = 94.0
    emit()

    _check_deadline_and_cancel()

    # Deduplicate by fingerprint, preferring higher severity.
    findings = _dedup_findings(findings)
    # Group cross-engine duplicates (same file, line and CWE) intelligently.
    findings = _consolidate_cross_engine(findings)

    deps = [f for f in findings if f.category == "dependency"]
    secrets = [f for f in findings if f.category == "secret"]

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
        config_snapshot=json.dumps({
            "profile": profile,
            "max_file_size_mb": settings.max_file_size_mb,
            "excluded_dirs": settings.excluded_dirs,
            "excluded_extensions": settings.excluded_extensions,
            "enable_internet_checks": settings.enable_internet_checks,
            "scan_timeout_seconds": settings.scan_timeout_seconds,
            "incremental": incremental,
        }),
        notes=(
            f"incremental: {len(changed_files)} changed files re-analyzed, "
            f"{len(carried_over)} findings carried over"
            if incremental else ""
        ),
        status="success",
        error_message="",
    )

    try:
        db.save_scan(record, findings)
    except Exception:
        log.exception("failed to persist scan")

    # File hash cache (used by future incremental scans).  Built only when
    # incremental scanning is enabled so normal scans never pay hashing cost.
    if getattr(settings, "incremental_scans", False):
        try:
            import hashlib

            cache_entries: Dict[str, Dict[str, Any]] = {}
            for p in files:
                try:
                    rel = str(p.resolve().relative_to(project)).replace("\\", "/")
                    stat = p.stat()
                    h = hashlib.sha1()
                    with open(p, "rb") as fh:
                        for chunk in iter(lambda: fh.read(65536), b""):
                            h.update(chunk)
                    cache_entries[rel] = {
                        "mtime_ns": stat.st_mtime_ns,
                        "size": stat.st_size,
                        "sha1": h.hexdigest(),
                    }
                except OSError:
                    continue
            if cache_entries:
                db.update_file_cache(str(project), cache_entries)
        except Exception as exc:
            log.warning("file cache update failed: %s", exc)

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


# Scanner priority used when consolidating cross-engine duplicates: the most
# specific engine for a finding type wins on ties.
_SCANNER_PRIORITY = {
    "secret_scanner": 6,
    "vulnerability_detection": 5,
    "taint_analysis": 4,
    "static_analysis": 3,
    "bug_detection": 2,
    "osv": 5,
    "bandit": 3,
    "semgrep": 3,
    "ruff": 2,
    "eslint": 2,
    "gitleaks": 6,
    "git_history": 4,
}


def _dedup_findings(findings: List[Finding]) -> List[Finding]:
    """De-duplicate findings by fingerprint, keeping the highest severity."""
    by_fp: Dict[str, Finding] = {}
    for f in findings:
        existing = by_fp.get(f.fingerprint)
        if existing is None or f.severity.rank > existing.severity.rank:
            by_fp[f.fingerprint] = f
    return list(by_fp.values())


def _consolidate_cross_engine(findings: List[Finding]) -> List[Finding]:
    """Group duplicate findings that different engines produced for the SAME
    code location and the SAME weakness (identical file, line and CWE).

    A single hardcoded-password line, for example, is reported both by
    vulnerability_detection (VULN-HARDCODED-PASSWORD) and secret_scanner
    (GENERIC-PASSWORD-ASSIGN). The pipeline keeps the most informative one
    (higher severity, then higher confidence, then engine specificity) so the
    user sees one finding instead of an echo. Distinct weaknesses are never
    merged: if the CWE or the location differs, both findings survive.
    """
    best: Dict[Tuple[str, int, str], Finding] = {}
    out: List[Finding] = []
    for f in findings:
        if not f.cwe or f.line_number <= 0:
            out.append(f)
            continue
        key = (f.file_path, f.line_number, f.cwe)
        existing = best.get(key)
        if existing is None:
            best[key] = f
            out.append(f)
            continue
        winner = _better_duplicate(f, existing)
        if winner is existing:
            pass  # keep what we already emitted
        else:
            # replace the previously emitted finding with the better variant
            idx = out.index(existing)
            out[idx] = winner
            best[key] = winner
    return out


def _better_duplicate(a: Finding, b: Finding) -> Finding:
    if a.severity.rank != b.severity.rank:
        return a if a.severity.rank > b.severity.rank else b
    if a.confidence.rank != b.confidence.rank:
        return a if a.confidence.rank > b.confidence.rank else b
    pa = _SCANNER_PRIORITY.get(a.scanner, 0)
    pb = _SCANNER_PRIORITY.get(b.scanner, 0)
    return a if pa >= pb else b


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
