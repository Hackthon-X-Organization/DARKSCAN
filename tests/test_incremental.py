"""Regression tests: incremental scanning + failure recording (v1.1)."""

import time

from darkscan.config import Settings
from darkscan.database import Database
from darkscan.utils.workers import CancelledError, ScanContext, run_scan_pipeline


def _project(tmp_path, content):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.py").write_text(content, encoding="utf-8")
    return tmp_path


def test_cancelled_scan_is_recorded(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    project = _project(tmp_path / "proj1", "x = 1\n")
    ctx = ScanContext()
    ctx.cancel()  # cancel before start
    settings = Settings()
    settings.db_path = db.path
    try:
        run_scan_pipeline(str(project), settings, "quick", cancel=ctx, db=db)
    except CancelledError:
        pass
    stats = db.scan_history_stats()
    assert stats["cancelled"] == 1
    failed_scan = db.list_scans_filtered(status="cancelled")[0]
    assert failed_scan.error_message


def test_incremental_second_scan_carries_over(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    project = _project(tmp_path / "proj2",
                       'import subprocess\n'
                       'cmd = "ls"\n'
                       'subprocess.run("ls " + cmd, shell=True)\n')
    settings = Settings()
    settings.db_path = db.path
    settings.incremental_scans = True

    # First scan: full, builds the file cache
    result1 = run_scan_pipeline(str(project), settings, "standard", db=db)
    assert result1.record.status == "success"
    cache = db.get_file_cache(str(project.resolve()))
    assert cache, "file cache was not built"
    first_count = len(result1.findings)
    assert first_count > 0

    # Second scan without changes: incremental, same findings carried over
    result2 = run_scan_pipeline(str(project), settings, "standard", db=db)
    assert "carried over" in result2.record.notes
    assert len(result2.findings) == first_count
    # Scores match (identical finding sets)
    assert result2.record.security_score == result1.record.security_score

    # Third scan after modifying the file: file re-analyzed
    time.sleep(0.02)  # ensure mtime changes
    (project / "app.py").write_text('import subprocess\ncmd = "ls"\n'
                                    'subprocess.run("ls " + cmd, shell=True)\n'
                                    'subprocess.run("cat /etc/passwd", shell=True)\n',
                                    encoding="utf-8")
    result3 = run_scan_pipeline(str(project), settings, "standard", db=db)
    assert len(result3.findings) >= first_count


def test_deep_profile_ignores_incremental(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    project = _project(tmp_path / "proj3", "import os\nos.system('ls')\n")
    settings = Settings()
    settings.db_path = db.path
    settings.incremental_scans = True
    result1 = run_scan_pipeline(str(project), settings, "deep", db=db)
    result2 = run_scan_pipeline(str(project), settings, "deep", db=db)
    assert "carried over" not in (result2.record.notes or "")


def test_incremental_disabled_by_default(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    project = _project(tmp_path / "proj4", "x = 1\n")
    settings = Settings()  # incremental_scans defaults to False
    settings.db_path = db.path
    result1 = run_scan_pipeline(str(project), settings, "standard", db=db)
    result2 = run_scan_pipeline(str(project), settings, "standard", db=db)
    assert "carried over" not in (result2.record.notes or "")


def test_successful_scan_recorded_with_status(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    project = _project(tmp_path / "proj5", "x = 1\n")
    settings = Settings()
    settings.db_path = db.path
    result = run_scan_pipeline(str(project), settings, "quick", db=db)
    assert result.record.status == "success"
    stored = db.get_scan(result.scan_id)
    assert stored.status == "success"


def test_record_scan_outcome_survives_duplicate_ids(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.record_scan_outcome("dup", "p", "/p", "quick",
                           "2026-01-01T00:00:00", "2026-01-01T00:00:01", 1.0,
                           "failed", "first")
    db.record_scan_outcome("dup", "p", "/p", "quick",
                           "2026-01-01T00:00:00", "2026-01-01T00:00:01", 1.0,
                           "failed", "second")
    rows = db.list_scans_filtered(status="failed")
    assert len(rows) == 1
    assert rows[0].error_message == "second"
