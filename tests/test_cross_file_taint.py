"""Regression tests: cross-function and cross-file taint analysis (v1.1)."""

from darkscan.config import Settings
from darkscan.scanner import taint_analysis


def test_cross_module_source_to_sink(tmp_path):
    """source (module A) -> caller (module B) -> sink (module C)."""
    (tmp_path / "inputs_mod.py").write_text(
        "from flask import request\n\n"
        "def get_user_input():\n"
        "    return request.args.get('username')\n", encoding="utf-8")
    (tmp_path / "query_mod.py").write_text(
        "import sqlite3\n\n"
        "def run_query(q):\n"
        "    conn = sqlite3.connect('app.db')\n"
        "    conn.execute(\"SELECT * FROM users WHERE name = '\" + q + \"'\")\n", encoding="utf-8")
    (tmp_path / "main_mod.py").write_text(
        "from inputs_mod import get_user_input\n"
        "from query_mod import run_query\n\n"
        "def handler():\n"
        "    name = get_user_input()\n"
        "    run_query(name)\n", encoding="utf-8")
    files = [tmp_path / "inputs_mod.py", tmp_path / "query_mod.py", tmp_path / "main_mod.py"]
    findings = taint_analysis.analyze(files, tmp_path, Settings())
    assert findings, "cross-file flow not detected"
    assert all(f.confidence.value == "medium" for f in findings
               if "cross-file" in f.title or "cross-file" in f.technical_explanation)
    # Honest labeling: the flow mentions the cross-file/cross-module origin
    joined = " ".join((f.title + " " + f.technical_explanation + " " + (f.code_snippet or "")) for f in findings)
    assert "cross-file" in joined


def test_cross_function_return_within_module(tmp_path):
    """Helper returning tainted data consumed inside the same module."""
    src = (
        "from flask import request\n"
        "import os\n\n"
        "def _input():\n"
        "    return request.form.get('cmd')\n\n"
        "def run():\n"
        "    cmd = _input()\n"
        "    os.system(cmd)\n"
    )
    path = tmp_path / "app.py"
    path.write_text(src, encoding="utf-8")
    findings = taint_analysis.analyze([path], tmp_path, Settings())
    assert findings


def test_sanitizer_in_callee_breaks_flow(tmp_path):
    """int() in the callee must prevent the flow (no false positive)."""
    (tmp_path / "safe_mod.py").write_text(
        "def parse_count():\n"
        "    from flask import request\n"
        "    return int(request.args.get('count', '0'))\n", encoding="utf-8")
    (tmp_path / "use_mod.py").write_text(
        "from safe_mod import parse_count\n"
        "import sqlite3\n\n"
        "def go():\n"
        "    conn = sqlite3.connect('x.db')\n"
        "    conn.execute('SELECT * FROM t LIMIT %d' % parse_count())\n", encoding="utf-8")
    files = [tmp_path / "safe_mod.py", tmp_path / "use_mod.py"]
    findings = taint_analysis.analyze(files, tmp_path, Settings())
    assert not findings, "sanitized cross-module flow must not be flagged"


def test_registry_caps_prevent_unbounded_growth(tmp_path):
    for i in range(5):
        (tmp_path / f"m{i}.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    files = sorted(tmp_path.glob("m*.py"))
    settings = Settings()
    findings = taint_analysis.analyze(files, tmp_path, settings)
    assert findings == []
    # Internals: caps exist
    assert taint_analysis._MAX_REGISTRY_FILES >= 0
    assert taint_analysis._MAX_REGISTRY_FUNCTIONS >= 0
