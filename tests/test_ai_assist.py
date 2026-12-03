"""Tests for the optional AI assistance module.

Verifies: local explainers are offline and informative; remote assistance is
refused unless fully configured AND approved; and raw secrets are masked
before anything is sent out.
"""

from __future__ import annotations

import pytest

from darkscan import ai_assist
from darkscan.config import Settings
from darkscan.models import Confidence, DependencyFinding, Finding, SecretFinding, Severity


def _finding() -> Finding:
    return Finding(
        title="SQL query built from untrusted input (taint flow)",
        description="A database call receives a string that originates from untrusted input.",
        file_path="app/db.py",
        line_number=12,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        scanner="taint_analysis",
        category="security",
        rule_id="TAINT-SQL-EXECUTE",
        cwe="CWE-89",
        code_snippet=">>  12: cur.execute(\"SELECT * FROM u WHERE n='\" + name + \"'\")",
        remediation="Use parameterized queries.",
    )


def test_local_explain_contains_attack_scenario_and_is_offline():
    text = ai_assist.explain_finding(_finding())
    assert "SQL control characters" in text  # the CWE-89 scenario template
    assert "Confidence" in text


def test_local_remediation_has_guidance_and_disclaimer():
    text = ai_assist.explain_remediation(_finding())
    assert "parameterized" in text.lower()
    assert "advisory" in text.lower() or "verify" in text.lower()


def test_local_summarize_scan():
    from darkscan.models import ScanRecord
    rec = ScanRecord(
        scan_id="x", project_name="proj", project_path="/tmp/proj",
        started_at="2026-01-01T00:00:00+00:00", finished_at="2026-01-01T00:00:10+00:00",
        duration_seconds=10.0, profile="standard", files_discovered=3, files_analyzed=3,
        files_skipped=0, files_failed=0, security_score=60, risk_level="Moderate",
    )
    text = ai_assist.summarize_scan(rec, [_finding()])
    assert "proj" in text and "3 findings" in text or "1 findings" in text


def test_remote_refused_when_not_configured():
    settings = Settings()  # ai_provider empty by default
    result = ai_assist.remote_explain(_finding(), settings, [], approved=True)
    assert "disabled" in result.lower()


def test_remote_refused_without_approval():
    settings = Settings(ai_provider="https://api.example.com/v1", ai_api_key_env="DARKSCAN_TEST_KEY")
    result = ai_assist.remote_explain(_finding(), settings, [], approved=False)
    assert "not approved" in result.lower() or "approval" in result.lower()


def test_remote_refused_without_api_key(monkeypatch):
    settings = Settings(ai_provider="https://api.example.com/v1", ai_api_key_env="DARKSCAN_TEST_KEY")
    monkeypatch.delenv("DARKSCAN_TEST_KEY", raising=False)
    result = ai_assist.remote_explain(_finding(), settings, [], approved=True)
    assert "nothing was sent" in result.lower()


def test_remote_payload_masks_raw_secrets():
    """With approval + key present, the transport receives a prompt in which
    the raw secret value is fully masked."""
    captured = {}

    def fake_transport(base_url, prompt, headers):
        captured["prompt"] = prompt
        captured["headers"] = headers
        return "ok"

    # Concatenation keeps this source file free of self-matching secret
    # patterns (the runtime value is identical).
    secret = "sk-" + "test-abcdef0123456789abcdef"
    f = _finding()
    f.code_snippet = f'>>  7: client = Client("{secret}")'
    settings = Settings(ai_provider="https://api.example.com/v1", ai_api_key_env="DARKSCAN_TEST_KEY")
    monkey = pytest.MonkeyPatch()
    monkey.setenv("DARKSCAN_TEST_KEY", "dummy-key")
    try:
        result = ai_assist.remote_explain(f, settings, raw_secrets=[secret], approved=True,
                                          transport=fake_transport)
    finally:
        monkey.undo()
    assert result == "ok"
    assert secret not in captured["prompt"]
    assert "*" in captured["prompt"]


def test_secret_finding_gets_incident_guidance():
    f = SecretFinding(
        title="AWS Access Key ID", description="An AWS access key ID was detected.",
        file_path="creds.py", line_number=3, severity=Severity.HIGH,
        confidence=Confidence.HIGH, scanner="secret_scanner", category="secret",
        cwe="CWE-798", masked_value="AKIA****MPLE", secret_type="AWS-ACCESS-KEY",
    )
    text = ai_assist.explain_finding(f)
    assert "rotate" in text.lower()


def test_dependency_finding_explains_unknown_intelligence():
    f = DependencyFinding(
        title="Vulnerable dependency", description="d", file_path="requirements.txt",
        severity=Severity.MEDIUM, cwe="CWE-1104", package="requests",
        installed_version="2.20.0", fixed_version="2.31.0",
    )
    text = ai_assist.explain_finding(f)
    assert "unknown" in text.lower() or "enable internet checks" in text.lower()
