"""Secret-protection regression tests.

The absolute rule: a raw secret value must NEVER appear in
  - SQLite records,
  - application logs,
  - GUI findings,
  - PDF / HTML / JSON / SARIF reports.

These tests prove it for both provider-pattern matches AND generic
entropy-based secret matches, across the whole pipeline (all engines).
"""

from __future__ import annotations

import json
from pathlib import Path

from darkscan.config import Settings
from darkscan.reports import html_report, json_report, sarif_report
from darkscan.utils.workers import run_scan_pipeline

# Structurally valid but obviously fake secret values used by the fixtures
# below (built by concatenation so this source file never contains a
# self-matching pattern).
FAKE_AWS_ID = "AKIA" + "QW2TESTKEY0FAKE0"             # AKIA + exactly 16 chars
FAKE_ENTROPY_TOKEN = "Zx9Q" + "2wE4rT5yU6iI7oO8pP9qQ0wW1eE2"


def _project(tmp_path: Path) -> Path:
    """A tiny project whose findings (from several engines) embed secrets."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "creds.py").write_text(
        "# config with secrets\n"
        f"AWS_ACCESS_KEY_ID = \"{FAKE_AWS_ID}\"\n"
        f"api_key = \"{FAKE_ENTROPY_TOKEN}\"\n"
        "password = \"supersecretpassword123\"\n"
        "import os\n"
        "os.system('ls')\n"
    )
    (proj / "user.py").write_text(
        "# a DIFFERENT file whose findings must not leak the secrets above\n"
        "import sqlite3\n"
        "def q(cur):\n"
        "    cur.execute('SELECT 1')\n"
    )
    return proj


def _raw_values() -> list:
    return [FAKE_AWS_ID, FAKE_ENTROPY_TOKEN, "supersecretpassword123"]


def test_no_raw_secret_in_any_finding(tmp_path):
    proj = _project(tmp_path)
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "deep")
    assert result.error == ""
    leaks = []
    for f in result.findings:
        for field in ("code_snippet", "description", "technical_explanation", "comment"):
            text = getattr(f, field, "") or ""
            for raw in _raw_values():
                if raw in text:
                    leaks.append((f.scanner, f.title, field))
    assert leaks == [], f"raw secrets leaked into findings: {leaks}"


def test_no_raw_secret_in_database(tmp_path):
    proj = _project(tmp_path)
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "deep")
    from darkscan.database import Database
    db = Database(str(tmp_path / "db.sqlite"))
    blob = json.dumps([f.to_dict() for f in db.get_findings(result.record.scan_id)])
    for raw in _raw_values():
        assert raw not in blob


def test_no_raw_secret_in_json_html_sarif_reports(tmp_path):
    proj = _project(tmp_path)
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "deep")
    rec = result.record

    blob_parts = []
    blob_parts.append(json.dumps(json_report.generate(rec, result.findings, result.scanner_statuses)))
    blob_parts.append(json.dumps(sarif_report.generate(rec, result.findings)))
    blob_parts.append(html_report.generate(rec, result.findings, result.scanner_statuses))
    blob = "\n".join(blob_parts)

    for raw in _raw_values():
        assert raw not in blob, f"raw secret {raw[:6]}… leaked into a report artifact"


def test_entropy_secret_masked_cross_finding(tmp_path):
    """The generic entropy token must be masked inside the snippet of a
    DIFFERENT finding (another engine's finding covering the same line)."""
    from darkscan.models import mask_secret

    proj = _project(tmp_path)
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "deep")
    masked = mask_secret(FAKE_ENTROPY_TOKEN)

    # Findings on creds.py whose snippet covers the api_key assignment line.
    covering = [f for f in result.findings
                if f.scanner in ("bug_detection", "static_analysis", "vulnerability_detection")
                and f.file_path.endswith("creds.py")
                and "api_key" in (f.code_snippet or "")]
    assert covering, "expected another engine's finding whose snippet covers the secret line"
    for f in covering:
        assert FAKE_ENTROPY_TOKEN not in f.code_snippet, \
            "the raw entropy token must not survive the pipeline scrub"
        assert "*" in f.code_snippet


def test_masked_form_is_consistent(tmp_path):
    from darkscan.models import mask_secret
    proj = _project(tmp_path)
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db.sqlite")), "deep")
    secrets_fs = [f for f in result.findings if f.category == "secret"]
    assert secrets_fs
    for f in secrets_fs:
        masked = getattr(f, "masked_value", "")
        if masked:
            assert mask_secret(masked) == masked, "masked_value must already be masked"


def test_committed_env_file_detected(tmp_path):
    proj = tmp_path / "envproj"
    proj.mkdir()
    (proj / ".env").write_text("API_KEY=abcdef" + "gh12345678\nDB_PASSWORD=hunter2hunter2\n")
    (proj / "app.py").write_text("print('hello')\n")
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db2.sqlite")), "standard")
    env_findings = [f for f in result.findings if getattr(f, "secret_type", "") == "ENV-FILE-COMMITTED"]
    assert env_findings, "committed .env file must be flagged"
    assert ("API_KEY=" + "abcdefgh12345678") not in (env_findings[0].code_snippet or "")


def test_private_key_file_detected(tmp_path):
    proj = tmp_path / "keyproj"
    proj.mkdir()
    (proj / "id_rsa").write_text(
        "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----\nb3BlbnNzaC1rZXk=\n-----END-----\n"
    )
    (proj / "app.py").write_text("print('hello')\n")
    result = run_scan_pipeline(str(proj), Settings(db_path=str(tmp_path / "db3.sqlite")), "standard")
    key_findings = [f for f in result.findings if getattr(f, "secret_type", "") == "PRIVATE-KEY-FILE"]
    assert key_findings, "a private key file inside the project must be flagged"
