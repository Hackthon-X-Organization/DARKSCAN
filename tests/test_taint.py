"""Tests for the AST-based taint analysis layer (Python).

Covers: source identification, sinks, data-flow propagation, sanitizers,
parameterized-query suppression, safe subprocess patterns and the basic
interprocedural flow. Both vulnerable and secure examples are tested.
"""

from __future__ import annotations

from pathlib import Path

from darkscan.config import Settings
from darkscan.scanner import taint_analysis as ta


def _scan(tmp_path: Path, code: str):
    p = tmp_path / "sample.py"
    p.write_text(code)
    return ta.analyze([p], tmp_path, Settings())


def test_direct_sql_taint_flow(tmp_path):
    code = (
        "import sqlite3\n"
        "from flask import request\n"
        "def handler():\n"
        "    conn = sqlite3.connect('db.sqlite')\n"
        "    cur = conn.cursor()\n"
        "    name = request.args.get('username')\n"
        "    q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n"
        "    cur.execute(q)\n"
    )
    findings = _scan(tmp_path, code)
    sql = [f for f in findings if f.rule_id == "TAINT-SQL-EXECUTE"]
    assert sql, "expected a SQL taint finding"
    assert sql[0].severity.value == "high"
    assert sql[0].cwe == "CWE-89"
    assert "source-to-sink" in sql[0].technical_explanation


def test_command_injection_taint_flow(tmp_path):
    code = (
        "import os\n"
        "from flask import request\n"
        "def handler():\n"
        "    name = request.form.get('name')\n"
        "    os.system(f'echo {name}')\n"
    )
    findings = _scan(tmp_path, code)
    assert any(f.rule_id == "TAINT-COMMAND-INJECTION" for f in findings)


def test_sanitized_flow_not_reported(tmp_path):
    code = (
        "import os\n"
        "from flask import request\n"
        "def handler():\n"
        "    uid = request.args.get('id')\n"
        "    n = int(uid)\n"
        "    os.system('kill %d' % n)\n"
    )
    findings = _scan(tmp_path, code)
    assert not [f for f in findings if f.rule_id == "TAINT-COMMAND-INJECTION"], \
        "int() conversion must clear taint for command sinks"


def test_parameterized_query_not_reported(tmp_path):
    code = (
        "import sqlite3\n"
        "from flask import request\n"
        "def handler():\n"
        "    conn = sqlite3.connect('db.sqlite')\n"
        "    cur = conn.cursor()\n"
        "    uid = request.args.get('id')\n"
        "    cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
    )
    findings = _scan(tmp_path, code)
    assert not [f for f in findings if f.rule_id == "TAINT-SQL-EXECUTE"], \
        "parameterized queries are a safe pattern and must not be reported"


def test_list_argument_subprocess_not_reported(tmp_path):
    code = (
        "import subprocess\n"
        "from flask import request\n"
        "def handler():\n"
        "    arg = request.args.get('arg')\n"
        "    subprocess.run(['ls', '--', arg], shell=False)\n"
    )
    findings = _scan(tmp_path, code)
    assert not [f for f in findings if f.rule_id == "TAINT-COMMAND-INJECTION"]


def test_interprocedural_flow_reported_with_medium_confidence(tmp_path):
    code = (
        "import os\n"
        "from flask import request\n"
        "def run(cmd):\n"
        "    os.system(cmd)\n"
        "def caller():\n"
        "    c = request.args.get('cmd')\n"
        "    run(c)\n"
    )
    findings = _scan(tmp_path, code)
    flows = [f for f in findings if f.rule_id == "TAINT-COMMAND-INJECTION"]
    assert flows, "expected the interprocedural flow to be reported"
    assert flows[0].confidence.value == "medium"
    assert "interprocedural" in flows[0].technical_explanation


def test_weak_source_os_environ_is_medium_confidence(tmp_path):
    code = (
        "import os\n"
        "import subprocess\n"
        "def handler():\n"
        "    value = os.environ.get('USER_CMD')\n"
        "    subprocess.run(value, shell=True)\n"
    )
    findings = _scan(tmp_path, code)
    flows = [f for f in findings if f.rule_id == "TAINT-COMMAND-INJECTION"]
    assert flows
    assert flows[0].confidence.value == "medium"


def test_secure_code_produces_no_taint_findings(tmp_path):
    code = (
        "import sqlite3\n"
        "import subprocess\n"
        "def handler(uid):\n"
        "    conn = sqlite3.connect('db.sqlite')\n"
        "    cur = conn.cursor()\n"
        "    cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
        "    subprocess.run(['ls', uid], shell=False)\n"
    )
    findings = _scan(tmp_path, code)
    assert findings == [], "no untrusted sources -> no taint findings"


def test_syntax_error_file_returns_empty(tmp_path):
    p = tmp_path / "broken.py"
    p.write_text("def f(:\n")
    assert ta.analyze([p], tmp_path, Settings()) == []
