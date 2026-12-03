"""Reliability regression tests: timeout enforcement, cancellation,
subprocess safety, accurate file counters and engine status honesty."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from darkscan.config import Settings
from darkscan.utils.helpers import run_subprocess, terminate_active_subprocesses
from darkscan.utils.workers import (
    CancelledError,
    ScanContext,
    ScanTimeoutError,
    run_scan_pipeline,
)


def _project(tmp_path: Path, n_files: int = 3) -> Path:
    proj = tmp_path / "proj"
    proj.mkdir()
    for i in range(n_files):
        (proj / f"m{i}.py").write_text(f"import os\nx = {i}\n")
    return proj


# ---------------------------------------------------------------------------
# Scan timeout (settings.scan_timeout_seconds must actually be enforced)
# ---------------------------------------------------------------------------


class _FakeTime:
    """time.time() replacement that jumps forward after the first few calls,
    forcing the pipeline's deadline check to trip. The real clock is captured
    BEFORE patching (the monkeypatch replaces the shared time module attr)."""

    def __init__(self, real_fn, jump_after=2, jump=10000):
        self._real_fn = real_fn
        self.calls = 0
        self.jump_after = jump_after
        self.jump = jump

    def time(self):
        self.calls += 1
        value = self._real_fn()
        if self.calls > self.jump_after:
            value += self.jump
        return value


def test_scan_timeout_is_enforced(tmp_path, monkeypatch):
    import darkscan.utils.workers as workers

    real_time_fn = time.time  # captured before patching
    proj = _project(tmp_path)
    settings = Settings(db_path=str(tmp_path / "db.sqlite"), scan_timeout_seconds=1800)
    fake = _FakeTime(real_time_fn)
    monkeypatch.setattr(workers.time, "time", fake.time)
    with pytest.raises(ScanTimeoutError) as excinfo:
        run_scan_pipeline(str(proj), settings, "standard")
    assert "timeout" in str(excinfo.value.message).lower()


# ---------------------------------------------------------------------------
# Cancellation (also terminates external subprocesses)
# ---------------------------------------------------------------------------


def test_pre_cancelled_scan_raises_cancellederror(tmp_path):
    proj = _project(tmp_path)
    ctx = ScanContext()
    ctx.cancel()  # cancel before starting
    with pytest.raises(CancelledError):
        run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "standard",
                          cancel=ctx)


def test_cancel_between_files_stops_scan(tmp_path):
    """Cancellation is checked per file, so a cancel issued from the progress
    callback stops the scan quickly instead of running to completion."""
    proj = _project(tmp_path, n_files=30)
    ctx = ScanContext()
    settings = Settings(db_path=str(tmp_path / "db.sqlite"))

    seen = {"count": 0}

    def progress(p):
        seen["count"] += 1
        if seen["count"] >= 3:
            ctx.cancel()

    with pytest.raises(CancelledError):
        run_scan_pipeline(str(proj), settings, "standard", progress=progress, cancel=ctx)


def test_cancelled_error_has_friendly_message():
    exc = CancelledError()
    assert str(exc) == "Scan cancelled by user."
    assert str(exc) != "", "the GUI must never show an empty error message"


# ---------------------------------------------------------------------------
# Subprocess safety
# ---------------------------------------------------------------------------


def test_run_subprocess_timeout_kills_child():
    start = time.time()
    code, out, err = run_subprocess(["sleep", "5"], timeout=1)
    elapsed = time.time() - start
    assert code == 124
    assert "TIMEOUT" in err
    assert elapsed < 4, "timeout must actually kill the child promptly"


def test_run_subprocess_cancel_event_kills_child():
    event = threading.Event()
    timer = threading.Timer(0.5, event.set)
    timer.start()
    start = time.time()
    code, out, err = run_subprocess(["sleep", "5"], timeout=30, cancel_event=event)
    elapsed = time.time() - start
    timer.join()
    assert code == 130
    assert "CANCELLED" in err
    assert elapsed < 4, "cancellation must terminate the external process"


def test_run_subprocess_output_cap():
    # ~200KB of output; cap at 1000 chars to prove truncation keeps the tail.
    code, out, err = run_subprocess(
        ["python3", "-c", "print('A'*200000)"], timeout=30, output_limit=1000
    )
    assert code == 0
    assert len(out) <= 1000
    assert out.endswith("A") or out.strip().endswith("A")


def test_run_subprocess_missing_binary():
    code, out, err = run_subprocess(["definitely-not-a-real-binary-xyz"], timeout=5)
    assert code == 127
    assert err == "NOT_FOUND"


def test_terminate_active_subprocesses_is_safe():
    # No subprocesses running -> returns 0, never raises.
    assert terminate_active_subprocesses() >= 0


# ---------------------------------------------------------------------------
# Accurate file counters + honest engine status
# ---------------------------------------------------------------------------


def test_file_counters_are_real(tmp_path):
    proj = _project(tmp_path, n_files=2)
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "standard")
    rec = result.record
    assert rec.files_discovered == 2
    assert rec.files_analyzed == 2, "both files are analyzed by the built-in engines"
    assert rec.files_failed == 0


def test_osv_engine_status_is_honest(tmp_path):
    """The OSV integration must never fail with a Python TypeError — it either
    runs, or reports that the tool is missing, or is disabled."""
    proj = _project(tmp_path)
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "standard")
    status = result.scanner_statuses.get("osv", "")
    assert "unexpected keyword argument" not in status
    assert status.startswith(("ok", "disabled", "error: osv-scanner is not installed"))


def test_engine_failure_does_not_crash_scan(tmp_path):
    """A broken engine (monkeypatched to raise) is recorded as an error while
    the rest of the scan completes normally."""
    import darkscan.scanner.bug_detection as bd
    proj = _project(tmp_path)
    settings = Settings(db_path=str(tmp_path / "db.sqlite"))

    import darkscan.utils.workers as workers

    original = bd.analyze
    monkey_target = workers

    def boom(*args, **kwargs):
        raise RuntimeError("engine exploded")

    # Patch the engine module attribute the worker's lambda resolves via.
    workers_ref = workers
    saved = workers_ref  # keep reference for restore
    bd.analyze = boom
    try:
        result = run_scan_pipeline(str(proj), settings, "standard")
    finally:
        bd.analyze = original
    assert result.error == ""
    assert result.scanner_statuses.get("bug_detection", "").startswith("error")
    assert result.scanner_statuses.get("static_analysis", "").startswith("ok")


def test_progress_percent_advances(tmp_path):
    proj = _project(tmp_path, n_files=5)
    percents = []

    def progress(p):
        percents.append(p.percent)

    run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "deep", progress=progress)
    assert percents, "progress callbacks must be emitted"
    assert percents[-1] == 100.0
    assert max(percents[:-1]) > 5.0, "percent must advance beyond the initial 0/5"
