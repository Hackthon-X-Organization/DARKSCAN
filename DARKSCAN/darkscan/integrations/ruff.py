"""Ruff integration (fast Python linter, including some security checks)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, Severity
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()


def is_available() -> bool:
    return bool(which("ruff"))


def version() -> str:
    code, out, err = run_subprocess(["ruff", "--version"], timeout=15)
    return (out + err).strip()


def run(root: Path, settings: Settings) -> List[Finding]:
    if not is_available():
        raise RuntimeError("ruff is not installed")
    args = [
        "ruff",
        "check",
        "--output-format", "json",
        "--no-cache",
        "--select", "S,B,UP,F,E9",  # Security, Bugbear, Pyupgrade, Pyflakes, syntax errors
        "--ignore", "E501",  # line length handled by formatters
        str(root),
    ]
    code, out, err = run_subprocess(args, timeout=settings.scan_timeout_seconds)
    if code not in (0, 1):
        raise RuntimeError(f"ruff failed (exit {code}): {err[:300]}")
    if not out.strip():
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"ruff output not JSON: {exc}") from exc

    findings: List[Finding] = []
    for res in data:
        code_id = res.get("code", "")
        message = res.get("message", "")
        # S-rules are security
        if code_id.startswith("S"):
            sev = Severity.MEDIUM
            category = "security"
            cwe = "CWE-000"  # ruff does not provide CWE
        elif code_id.startswith("B"):
            sev = Severity.LOW
            category = "bug"
            cwe = ""
        elif code_id.startswith("F") and code_id in ("F821", "F811"):
            sev = Severity.HIGH
            category = "bug"
            cwe = ""
        elif code_id.startswith("E9"):
            sev = Severity.HIGH
            category = "bug"
            cwe = ""
        else:
            sev = Severity.INFORMATIONAL
            category = "bug"
            cwe = ""
        path = res.get("filename", "")
        try:
            path = str(Path(path).relative_to(root))
        except (ValueError, TypeError):
            pass
        loc = res.get("location", {})
        line_no = int(loc.get("row", 0) or 0)
        findings.append(Finding(
            title=f"Ruff: {code_id}",
            description=message,
            file_path=path,
            line_number=line_no,
            code_snippet=res.get("url", "") and "" or "",
            severity=sev,
            confidence=Confidence.HIGH,
            scanner="ruff",
            category=category,
            cwe="" if cwe == "CWE-000" else cwe,
            remediation=res.get("fix", {}).get("message", "") or message,
            technical_explanation=message,
            references=[f"https://docs.astral.sh/ruff/rules/{code_id}/"],
            language="python",
        ))
    return findings
