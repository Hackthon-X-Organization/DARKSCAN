"""Regression tests for the self-scan quality round (v1.1.1).

Every test maps to a real finding or defect that was reported and fixed:

  - TAINT-DESERIALIZATION false positive on json.loads
  - VULN-EVAL / VULN-EXEC false positives on Qt ``.exec()`` calls and on
    matches inside string literals / docstrings
  - VULN-SSL-VERIFY-FALSE false positive inside documentation strings
  - STATIC-SYNTAX-ERROR false positive on dependency manifests
  - unused-import false positives (``__future__`` imports, ``__init__.py``
    re-exports)
  - secret findings on already-masked placeholder values
  - gitleaks .gitleaksignore support
  - database migration fragment validation
  - About page Qt.TextFormat crash
  - dashboard chart axis accumulation
"""

import os
import sys

import pytest

PROJECT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT)

from darkscan.config import Settings  # noqa: E402
from darkscan.database import (  # noqa: E402
    _SQL_DDL_RE,
    _SQL_IDENTIFIER_RE,
    Database,
)
from darkscan.scanner.secret_scanner import analyze as secret_analyze  # noqa: E402
from darkscan.scanner.static_analysis import analyze as static_analyze  # noqa: E402
from darkscan.scanner.taint_analysis import analyze as taint_analyze  # noqa: E402
from darkscan.scanner.vulnerability_detection import analyze as vuln_analyze  # noqa: E402
from darkscan.utils.helpers import (  # noqa: E402
    offset_in_spans,
    python_string_comment_spans,
)


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Taint analysis: json.loads is NOT a deserialization sink
# ---------------------------------------------------------------------------

def test_taint_json_loads_not_reported_as_deserialization(tmp_path):
    code = (
        "import json\n"
        "def handler():\n"
        "    data = request.data\n"
        "    return json.loads(data.decode())\n"
    )
    findings = taint_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "TAINT-DESERIALIZATION" not in _rule_ids(findings)


def test_taint_pickle_loads_still_reported(tmp_path):
    code = (
        "import pickle\n"
        "def handler():\n"
        "    data = request.data\n"
        "    return pickle.loads(data)\n"
    )
    findings = taint_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "TAINT-DESERIALIZATION" in _rule_ids(findings)


def test_taint_pickle_loads_via_from_import_reported(tmp_path):
    code = (
        "from pickle import loads\n"
        "def handler():\n"
        "    return loads(request.data)\n"
    )
    findings = taint_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "TAINT-DESERIALIZATION" in _rule_ids(findings)


# ---------------------------------------------------------------------------
# Vulnerability detection: Qt .exec() calls and string literals
# ---------------------------------------------------------------------------

def test_vuln_exec_not_flagged_for_qt_method_calls(tmp_path):
    code = (
        "from PySide6.QtWidgets import QDialog, QApplication, QMenu\n"
        "def show():\n"
        "    dialog = QDialog()\n"
        "    dialog.exec()\n"
        "    menu = QMenu()\n"
        "    menu.exec(QApplication.instance().primaryScreen().geometry().center())\n"
    )
    findings = vuln_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "VULN-EXEC" not in _rule_ids(findings)


def test_vuln_exec_still_flagged_for_builtin_call(tmp_path):
    code = "exec(user_input)\n"
    findings = vuln_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "VULN-EXEC" in _rule_ids(findings)


def test_vuln_eval_still_flagged_for_builtin_call(tmp_path):
    code = "result = eval(user_input)\n"
    findings = vuln_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "VULN-EVAL" in _rule_ids(findings)


def test_vuln_eval_not_flagged_inside_string_literal(tmp_path):
    code = (
        'DOC = "eval() executes arbitrary code. Replace eval with ast.literal_eval."\n'
        'HINT = "Use JSON.parse (JavaScript) instead of eval()"\n'
    )
    findings = vuln_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "VULN-EVAL" not in _rule_ids(findings)


def test_vuln_ssl_verify_false_in_docstring_not_flagged(tmp_path):
    code = (
        '"""Detection rules:\n'
        '\n'
        '  - Weak TLS (ssl.PROTOCOL_TLSv1, verify=False)\n'
        '  - Remove verify=False or pin a custom CA bundle instead.\n'
        '"""\n'
        "import requests\n"
        "\n"
        "def fetch(url):\n"
        "    return requests.get(url, timeout=5)\n"
    )
    findings = vuln_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "VULN-SSL-VERIFY-FALSE" not in _rule_ids(findings)


def test_vuln_ssl_verify_false_still_flagged_in_code(tmp_path):
    code = "import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False, timeout=5)\n"
    findings = vuln_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "VULN-SSL-VERIFY-FALSE" in _rule_ids(findings)


def test_cmd_inject_not_flagged_inside_test_data_string(tmp_path):
    code = (
        "EXAMPLE = 'import subprocess\\n'\n"
        "EXAMPLE += 'subprocess.run(\"ls \" + cmd, shell=True)\\n'\n"
    )
    findings = vuln_analyze([_write(tmp_path, "a.py", code)], tmp_path, Settings())
    assert "VULN-CMD-INJECT-SHELL-TRUE" not in _rule_ids(findings)


# ---------------------------------------------------------------------------
# Static analysis: manifests, __future__ imports, __init__ re-exports
# ---------------------------------------------------------------------------

def test_static_analysis_skips_dependency_manifests(tmp_path):
    p = _write(tmp_path, "requirements.txt", "PySide6>=6.5,<7\nJinja2>=3.1.6\n")
    findings = static_analyze([p], tmp_path, Settings())
    assert "STATIC-SYNTAX-ERROR" not in _rule_ids(findings)
    assert findings == []


def test_static_analysis_still_reports_py_syntax_errors(tmp_path):
    p = _write(tmp_path, "broken.py", "def f(:\n    pass\n")
    findings = static_analyze([p], tmp_path, Settings())
    assert "STATIC-SYNTAX-ERROR" in _rule_ids(findings)


def test_future_import_not_reported_unused(tmp_path):
    p = _write(tmp_path, "mod.py", "from __future__ import annotations\n\n\ndef f() -> str:\n    return 'x'\n")
    findings = static_analyze([p], tmp_path, Settings())
    assert "STATIC-UNUSED-IMPORT" not in _rule_ids(findings)


def test_init_py_reexports_not_reported_unused(tmp_path):
    p = _write(tmp_path, "__init__.py", "from darkscan.models import Finding, Severity\n")
    findings = static_analyze([p], tmp_path, Settings())
    assert "STATIC-UNUSED-IMPORT" not in _rule_ids(findings)


def test_unused_import_still_reported_in_normal_module(tmp_path):
    p = _write(tmp_path, "mod.py", "import json\n\n\ndef f():\n    return 1\n")
    findings = static_analyze([p], tmp_path, Settings())
    assert "STATIC-UNUSED-IMPORT" in _rule_ids(findings)


# ---------------------------------------------------------------------------
# Secret scanner: masked placeholders are never findings
# ---------------------------------------------------------------------------

def test_masked_secret_string_not_flagged(tmp_path):
    p = _write(tmp_path, "notes.py",
               'assert "sk-1***************************cdef" not in snippet\n')
    findings = secret_analyze([p], tmp_path, Settings())
    assert findings == []


# ---------------------------------------------------------------------------
# Gitleaks integration: .gitleaksignore parsing (no binary needed)
# ---------------------------------------------------------------------------

def test_gitleaks_ignore_file_parsing(tmp_path):
    from darkscan.integrations.gitleaks import _load_ignore_file
    (tmp_path / ".gitleaksignore").write_text(
        "# comment line\n"
        "tests/fixtures/vulnerable.py:15:generic-api-key\n"
        "abc123def456:tests/fixtures/vulnerable.py:19:aws-access-token\n"
        "not-a-fingerprint-line\n"
        "bad/path.py:notanumber:rule\n"
        "\n",
        encoding="utf-8")
    entries = _load_ignore_file(tmp_path)
    assert ("tests/fixtures/vulnerable.py", 15, "generic-api-key") in entries
    assert ("tests/fixtures/vulnerable.py", 19, "aws-access-token") in entries
    assert len(entries) == 2  # malformed lines dropped


def test_gitleaks_ignore_file_absent(tmp_path):
    from darkscan.integrations.gitleaks import _load_ignore_file
    assert _load_ignore_file(tmp_path) == set()


# ---------------------------------------------------------------------------
# Database: migration fragment validation + list_scans integrity
# ---------------------------------------------------------------------------

def test_migration_fragment_patterns_reject_unsafe_values():
    assert _SQL_IDENTIFIER_RE.fullmatch("status")
    assert not _SQL_IDENTIFIER_RE.fullmatch("status; DROP TABLE users")
    assert not _SQL_IDENTIFIER_RE.fullmatch("1col")
    assert not _SQL_IDENTIFIER_RE.fullmatch("Status-Name")
    assert _SQL_DDL_RE.fullmatch("TEXT DEFAULT 'success'")
    assert _SQL_DDL_RE.fullmatch("TEXT DEFAULT ''")
    assert not _SQL_DDL_RE.fullmatch("TEXT; DROP TABLE users")
    assert not _SQL_DDL_RE.fullmatch("TEXT DEFAULT 'x'); DROP TABLE y--")


def test_database_init_and_filters_still_work(tmp_path):
    db = Database(str(tmp_path / "db.sqlite"))
    db.set_setting("k", "v")
    assert db.get_setting("k") == "v"
    # Every filter branch of list_scans_filtered must execute without SQL errors.
    assert db.list_scans_filtered(search="x") == []
    assert db.list_scans_filtered(status="success") == []
    assert db.list_scans_filtered(min_severity="critical") == []
    assert db.list_scans_filtered(date_from="2020-01-01", date_to="2030-01-01") == []
    assert db.list_scans_filtered(min_score=0, max_score=100) == []


# ---------------------------------------------------------------------------
# Helpers: python string/comment spans
# ---------------------------------------------------------------------------

def test_string_comment_spans_basic():
    code = 's = "eval()"\n# eval() comment\nx = eval(s)\n'
    spans = python_string_comment_spans(code)
    assert offset_in_spans(code.index('"eval()"'), spans)
    assert offset_in_spans(code.index("# eval()"), spans)
    assert not offset_in_spans(code.index("eval(s)"), spans)


# ---------------------------------------------------------------------------
# GUI: About page TextFormat, dashboard axes, scroll containers
# (skipped individually when Qt is unavailable — the non-GUI tests above
# still run in environments without native Qt libraries)
# ---------------------------------------------------------------------------

try:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication  # noqa: E402
    from darkscan.main import MainWindow  # noqa: E402
    _QT_AVAILABLE = True
except Exception:
    _QT_AVAILABLE = False

_QT_REASON = "PySide6/Qt native libraries unavailable"


@pytest.fixture(scope="module")
def _app():
    return QApplication.instance() or QApplication(sys.argv)


@pytest.fixture()
def window(_app, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    db = Database(str(tmp_path / "gui.db"))
    w = MainWindow(Settings(), db)
    yield w
    w.close()


@pytest.mark.skipif(not _QT_AVAILABLE, reason=_QT_REASON)
def test_about_page_constructs_and_navigates(window):
    window.navigate_to("about_page")
    assert window.stack.currentIndex() >= 0


@pytest.mark.skipif(not _QT_AVAILABLE, reason=_QT_REASON)
def test_pages_live_in_scroll_containers(window):
    from PySide6.QtWidgets import QScrollArea
    container = window._stack_widgets["settings_page"]
    assert isinstance(container, QScrollArea)
    assert container.widgetResizable()
    # The raw page API is still reachable for programmatic use.
    assert hasattr(window.pages["settings_page"], "_save")


@pytest.mark.skipif(not _QT_AVAILABLE, reason=_QT_REASON)
def test_navigate_to_uses_stack_containers(window):
    window.navigate_to("settings_page")
    assert window.stack.currentWidget() is window._stack_widgets["settings_page"]


def _seed_scans(db, n=3):
    """Insert n successful scans so the dashboard charts have real history."""
    from darkscan.models import ScanRecord
    import uuid as _uuid
    for i in range(n):
        rec = ScanRecord(
            scan_id=str(_uuid.uuid4()),
            project_name=f"proj{i}",
            project_path=f"/tmp/proj{i}",
            started_at=f"2026-01-0{i + 1}T10:00:00",
            finished_at=f"2026-01-0{i + 1}T10:00:0{i}",
            duration_seconds=1.0 + i,
            profile="standard",
            files_discovered=10,
            files_analyzed=10,
            files_skipped=0,
            files_failed=0,
            security_score=80 - 10 * i,
            risk_level="Low",
            findings_critical=0,
            findings_high=1 + i,
            findings_medium=2,
            findings_low=3,
            findings_informational=1,
        )
        db.save_scan(rec, [])


@pytest.mark.skipif(not _QT_AVAILABLE, reason=_QT_REASON)
def test_dashboard_refresh_does_not_accumulate_axes(window):
    _seed_scans(window.db, 3)
    page = window.pages["dashboard"]
    page.refresh()
    page.refresh()
    page.refresh()
    for chart in (page.score_chart, page.trend_chart):
        # Exactly one y-axis and one x-axis after repeated refreshes.
        assert len(chart.axes()) == 2, "chart axes accumulate across refreshes"


@pytest.mark.skipif(not _QT_AVAILABLE, reason=_QT_REASON)
def test_dashboard_score_axis_has_full_0_100_domain(window):
    from PySide6.QtCore import Qt as _Qt
    from PySide6.QtCharts import QValueAxis
    _seed_scans(window.db, 3)
    page = window.pages["dashboard"]
    page.refresh()
    y_axes = [a for a in page.score_chart.axes()
              if isinstance(a, QValueAxis) and a.alignment() == _Qt.AlignLeft]
    assert y_axes, "score chart has no y-axis"
    assert y_axes[0].max() == 100
    assert y_axes[0].min() == 0
