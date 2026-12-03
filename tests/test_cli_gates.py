"""Tests for the CLI security gates, exit codes and SBOM export.

Exit code contract:
  0 = scan ok / gate passed, 1 = usage error, 3 = gate tripped, 4 = scan error.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from darkscan.models import Confidence, Finding, Severity
from darkscan.utils.workers import _consolidate_cross_engine, _dedup_findings

ROOT = Path(__file__).resolve().parent.parent
RUN_PY = ROOT / "run.py"


def _run_cli(*args: str, cwd=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(RUN_PY), *args],
        capture_output=True, text=True, timeout=300, cwd=str(cwd or ROOT),
    )


def test_cli_gate_critical_trips(tmp_path):
    proc = _run_cli("--cli", "tests/fixtures", "--profile", "standard", "--fail-on", "critical")
    assert proc.returncode == 3, f"stderr: {proc.stderr[-500:]}"
    assert "SECURITY GATE FAILED" in proc.stderr


def test_cli_gate_none_returns_zero(tmp_path):
    proc = _run_cli("--cli", "tests/fixtures", "--profile", "quick", "--report-dir", str(tmp_path))
    assert proc.returncode == 0
    # report-dir now contains at least one JSON report file
    assert any(tmp_path.glob("*.json"))


def test_cli_gate_quick_clean_project_passes(tmp_path):
    # A clean project with no critical/high findings must pass the gate.
    proj = tmp_path / "clean"
    proj.mkdir()
    (proj / "app.py").write_text("print('hello')\n")
    proc = _run_cli("--cli", str(proj), "--profile", "standard", "--fail-on", "high")
    assert proc.returncode == 0
    assert "Security gate passed" in proc.stdout


def test_cli_missing_path_exit_1():
    proc = _run_cli("--cli", "/definitely/not/here/xyz")
    assert proc.returncode == 1


def test_cli_report_outputs_written(tmp_path):
    proc = _run_cli("--cli", "tests/fixtures", "--profile", "quick",
                    "--report-dir", str(tmp_path), "--sbom", "cyclonedx")
    assert proc.returncode == 0
    sarif = list(tmp_path.glob("*.sarif"))
    jsn = list(tmp_path.glob("*.json"))
    sbom_files = [p for p in tmp_path.glob("*.json") if "sbom" in p.name]
    assert sarif and jsn and sbom_files
    data = json.loads(sarif[0].read_text())
    assert data["version"] == "2.1.0"


# ---------------------------------------------------------------------------
# Pipeline consolidation helpers (used by the gate counts too)
# ---------------------------------------------------------------------------


def test_consolidation_merges_same_line_same_cwe():
    a = Finding(title="Hardcoded password", description="d", file_path="a.py", line_number=5,
                severity=Severity.HIGH, confidence=Confidence.MEDIUM, scanner="vulnerability_detection",
                category="security", rule_id="VULN-HARDCODED-PASSWORD", cwe="CWE-798")
    b = Finding(title="Hardcoded password assignment", description="d", file_path="a.py", line_number=5,
                severity=Severity.MEDIUM, confidence=Confidence.MEDIUM, scanner="secret_scanner",
                category="secret", rule_id="GENERIC-PASSWORD-ASSIGN", cwe="CWE-798")
    out = _consolidate_cross_engine([a, b])
    assert len(out) == 1
    assert out[0].scanner == "vulnerability_detection"  # higher severity wins


def test_consolidation_keeps_distinct_weaknesses():
    a = Finding(title="SQL injection", description="d", file_path="a.py", line_number=5,
                severity=Severity.HIGH, scanner="vulnerability_detection", cwe="CWE-89")
    b = Finding(title="Command injection", description="d", file_path="a.py", line_number=5,
                severity=Severity.HIGH, scanner="taint_analysis", cwe="CWE-78")
    out = _consolidate_cross_engine([a, b])
    assert len(out) == 2, "different CWE at the same line are distinct issues"


def test_dedup_prefers_higher_severity():
    a = Finding(title="x", description="d", file_path="a.py", line_number=1,
                severity=Severity.MEDIUM, scanner="s")
    b = Finding(title="x", description="d", file_path="a.py", line_number=1,
                severity=Severity.HIGH, scanner="s")
    out = _dedup_findings([a, b])
    assert len(out) == 1 and out[0].severity == Severity.HIGH
