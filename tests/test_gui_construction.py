"""Regression tests: GUI construction with the redesigned shell (v1.1).

Runs fully offscreen; skipped automatically when PySide6 or the native Qt
libraries are unavailable (e.g. CI containers without GL).
"""

import os
import sys

import pytest

PROJECT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT)

try:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from darkscan.config import Settings  # noqa: E402
    from darkscan.database import Database  # noqa: E402
    from darkscan.main import MainWindow, NAV_ITEMS  # noqa: E402
    from PySide6.QtWidgets import QApplication  # noqa: E402
    _QT_AVAILABLE = True
except Exception:  # ImportError on libEGL.so.1, missing Qt, etc.
    _QT_AVAILABLE = False

if not _QT_AVAILABLE:
    pytest.skip("PySide6/Qt native libraries unavailable", allow_module_level=True)


@pytest.fixture(scope="module")
def app():
    instance = QApplication.instance() or QApplication(sys.argv)
    yield instance


@pytest.fixture()
def window(app, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    db = Database(str(tmp_path / "gui.db"))
    w = MainWindow(Settings(), db)
    yield w
    w.close()


def test_navigation_has_all_required_entries():
    labels = [label for label, _ in NAV_ITEMS]
    required = [
        "Dashboard", "Scanner", "Code Security", "Vulnerability Intelligence",
        "Dependency Security", "Secrets Scanner", "API Security", "Web Security (DAST)",
        "Attack Surface", "Container Security", "Cloud Security", "AI Security Assistant",
        "Scan History", "Scan Comparison", "Reports", "Compliance",
        "Settings", "About DARKSCAN",
    ]
    for entry in required:
        assert entry in labels, f"missing navigation entry: {entry}"
    # Long-standing features are preserved
    assert "File Explorer" in labels
    assert "Scanner Tools" in labels


def test_twenty_pages_construct_and_navigate(window):
    assert len(window.pages) == 20
    for _, key in NAV_ITEMS:
        window.navigate_to(key)
        assert window._current_page_key == key


def test_theme_toggle_persists(window):
    window._toggle_theme()
    assert window.theme_manager.current == "darkscan-light"
    assert window.db.get_setting("ui.theme") == "darkscan-light"
    window._toggle_theme()
    assert window.theme_manager.current == "darkscan-dark"


def test_topbar_components_exist(window):
    assert hasattr(window, "global_search")
    assert hasattr(window, "notification_bell")
    assert hasattr(window, "theme_toggle")
    assert hasattr(window, "settings_shortcut")
    assert hasattr(window, "workspace_label")
    assert hasattr(window, "scan_status_indicator")
    from darkscan import __version__
    assert f"v{__version__}" in window.status_version_label.text()


def test_sidebar_is_scrollable(window):
    from PySide6.QtWidgets import QScrollArea
    assert window.sidebar.findChild(QScrollArea) is not None


def test_dashboard_uses_real_data(window, tmp_path):
    """Dashboard statistics must come from the database, not hardcoding."""
    from darkscan.models import Finding, ScanRecord
    record = ScanRecord(
        scan_id="dash1", project_name="proj", project_path="/proj",
        started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:00:10",
        duration_seconds=10.0, profile="quick", files_discovered=3, files_analyzed=3,
        files_skipped=0, files_failed=0, security_score=95, risk_level="Low",
        findings_critical=1,
    )
    window.db.save_scan(record, [Finding(title="t", description="d", file_path="a.py",
                                         line_number=1, severity="critical")])
    page = window.pages["dashboard"]
    page.refresh()
    assert page.card_total_scans.value_label.text() == "1"
    assert page.card_critical.value_label.text() == "1"
    assert page.card_open.value_label.text() == "1"


def test_history_page_filters_and_stats(window, tmp_path):
    from darkscan.models import Finding, ScanRecord
    window.db.save_scan(ScanRecord(
        scan_id="h1", project_name="alpha", project_path="/alpha",
        started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:00:10",
        duration_seconds=10.0, profile="deep", files_discovered=1, files_analyzed=1,
        files_skipped=0, files_failed=0, security_score=50, risk_level="High"), [])
    window.db.record_scan_outcome("h2", "alpha", "/alpha", "quick",
                                  "2026-01-02T00:00:00", "2026-01-02T00:00:05", 5.0,
                                  "failed", "boom")
    page = window.pages["history_page"]
    page._refresh()
    stats = page.ctx.db.scan_history_stats()
    assert stats["failed"] == 1 and stats["successful"] == 1

    page.combo_status.setCurrentIndex(page.combo_status.findData("failed"))
    page._refresh()
    assert page.table.rowCount() == 1

    page.combo_status.setCurrentIndex(0)
    page.combo_profile.setCurrentIndex(page.combo_profile.findData("deep"))
    page._refresh()
    assert page.table.rowCount() == 1


def test_ai_assistant_page_loads_scan(window, tmp_path):
    from darkscan.models import Finding, ScanRecord
    window.db.save_scan(ScanRecord(
        scan_id="ai1", project_name="proj", project_path="/proj",
        started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:00:10",
        duration_seconds=10.0, profile="quick", files_discovered=1, files_analyzed=1,
        files_skipped=0, files_failed=0, security_score=90, risk_level="Low"),
        [Finding(title="t", description="d", file_path="a.py", line_number=1,
                 severity="high", confidence="high", scanner="taint_analysis")])
    page = window.pages["ai_assistant"]
    page._refresh_scans()
    assert page.combo_scan.count() >= 1
    assert len(page._findings) == 1


def test_compliance_page_maps(window, tmp_path):
    from darkscan.models import Finding, ScanRecord
    window.db.save_scan(ScanRecord(
        scan_id="c1", project_name="proj", project_path="/proj",
        started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:00:10",
        duration_seconds=10.0, profile="quick", files_discovered=1, files_analyzed=1,
        files_skipped=0, files_failed=0, security_score=60, risk_level="Moderate"),
        [Finding(title="sqli", description="d", file_path="a.py", line_number=1,
                 severity="high", confidence="high", cwe="CWE-89",
                 owasp="A03:2021-Injection")])
    page = window.pages["compliance"]
    page._refresh_scans()
    page._map()
    assert page._result is not None
    assert page._result.mapped_findings >= 1
