"""Bandit integration (Python security linter).

Runs ``bandit -r <root> -f json`` and parses findings into the unified model.
If bandit is not installed, returns an empty list and the caller marks the
engine as unavailable.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, Severity
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()

SEVERITY_MAP = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
CONFIDENCE_MAP = {"HIGH": Confidence.HIGH, "MEDIUM": Confidence.MEDIUM, "LOW": Confidence.LOW}


def is_available() -> bool:
    return bool(which("bandit"))


def version() -> str:
    code, out, err = run_subprocess(["bandit", "--version"], timeout=15)
    text = (out + err).strip()
    return text.splitlines()[0] if text else ""


def run(root: Path, settings: Settings) -> List[Finding]:
    if not is_available():
        raise RuntimeError("bandit is not installed")
    args = [
        "bandit",
        "-r", str(root),
        "-f", "json",
        "-q",
        "--skip", "B101",  # assert usage is handled by our own engine
    ]
    code, out, err = run_subprocess(args, timeout=settings.scan_timeout_seconds)
    # Bandit exits non-zero when findings exist; that's expected.
    if code not in (0, 1, 2):
        raise RuntimeError(f"bandit failed (exit {code}): {err[:300]}")
    if not out.strip():
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"bandit output not JSON: {exc}") from exc

    findings: List[Finding] = []
    for res in data.get("results", []):
        sev = SEVERITY_MAP.get(res.get("issue_severity", "LOW"), Severity.LOW)
        conf = CONFIDENCE_MAP.get(res.get("issue_confidence", "MEDIUM"), Confidence.MEDIUM)
        issue_text = res.get("issue_text", "")
        test_id = res.get("test_id", "")
        cwe_id = res.get("issue_cwe", {}).get("id", "") if isinstance(res.get("issue_cwe"), dict) else ""
        cwe = f"CWE-{cwe_id}" if cwe_id else ""
        line_no = int(res.get("line_number", 0) or 0)
        file_path = res.get("filename", "")
        try:
            file_path = str(Path(file_path).relative_to(root))
        except (ValueError, TypeError):
            pass
        findings.append(Finding(
            title=f"Bandit: {test_id} {issue_text[:80]}",
            description=issue_text,
            file_path=file_path,
            line_number=line_no,
            code_snippet=res.get("line_range", "") and str(res.get("line_range")) or "",
            severity=sev,
            confidence=conf,
            scanner="bandit",
            category="security",
            cwe=cwe,
            remediation=res.get("more_info", "") or "See Bandit documentation.",
            technical_explanation=issue_text,
            references=[res.get("more_info", "")] if res.get("more_info") else [],
            language="python",
        ))
    return findings
