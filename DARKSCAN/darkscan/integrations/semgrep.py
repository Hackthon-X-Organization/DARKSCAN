"""Semgrep integration (multi-language static analyzer)."""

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
    return bool(which("semgrep"))


def version() -> str:
    code, out, err = run_subprocess(["semgrep", "--version"], timeout=15)
    return (out + err).strip()


def run(root: Path, settings: Settings) -> List[Finding]:
    if not is_available():
        raise RuntimeError("semgrep is not installed")
    args = [
        "semgrep",
        "scan",
        "--config", "auto",
        "--json",
        "--quiet",
        "--no-rewrite-rule-ids",
        str(root),
    ]
    code, out, err = run_subprocess(args, timeout=settings.scan_timeout_seconds)
    if code not in (0, 1):
        raise RuntimeError(f"semgrep failed (exit {code}): {err[:300]}")
    if not out.strip():
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"semgrep output not JSON: {exc}") from exc

    findings: List[Finding] = []
    for res in data.get("results", []):
        sev_str = (res.get("extra", {}).get("severity") or "INFO").upper()
        sev = {
            "ERROR": Severity.HIGH,
            "WARNING": Severity.MEDIUM,
            "INFO": Severity.INFORMATIONAL,
        }.get(sev_str, Severity.INFORMATIONAL)
        conf = Confidence.MEDIUM
        message = res.get("extra", {}).get("message", "")
        rule_id = res.get("check_id", "")
        path = res.get("path", "")
        try:
            path = str(Path(path).relative_to(root))
        except (ValueError, TypeError):
            pass
        start = res.get("start", {})
        line_no = int(start.get("line", 0) or 0)
        cwe = ""
        meta = res.get("extra", {}).get("metadata", {}) or {}
        for k in ("cwe", "cwe_id"):
            if k in meta and meta[k]:
                val = meta[k]
                if isinstance(val, list) and val:
                    val = val[0]
                cwe = str(val)
                if not cwe.startswith("CWE-"):
                    cwe = f"CWE-{cwe}"
                break
        owasp = ""
        for k in ("owasp", "owasp_top_10"):
            if k in meta and meta[k]:
                val = meta[k]
                if isinstance(val, list) and val:
                    val = val[0]
                owasp = str(val)
                break
        findings.append(Finding(
            title=f"Semgrep: {rule_id}",
            description=message,
            file_path=path,
            line_number=line_no,
            code_snippet=res.get("extra", {}).get("lines", ""),
            severity=sev,
            confidence=conf,
            scanner="semgrep",
            category="security",
            cwe=cwe,
            owasp=owasp,
            remediation=res.get("extra", {}).get("fix", "") or message,
            technical_explanation=message,
            references=meta.get("references", []) if isinstance(meta.get("references"), list) else [],
            language=res.get("extra", {}).get("language", ""),
        ))
    return findings
