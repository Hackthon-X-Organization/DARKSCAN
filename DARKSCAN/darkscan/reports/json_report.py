"""JSON report generator.

The JSON report is the canonical structured artifact. It contains everything
the PDF and HTML reports contain, in machine-readable form. SARIF is a
separate, more constrained format for code-scanning platforms.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from darkscan.models import Finding, ScanRecord
from darkscan.scanner.cwe_mapper import summarize as cwe_summary
from darkscan.scanner.owasp_mapper import summarize as owasp_summary
from darkscan.scanner.scoring import methodology_text


def generate(record: ScanRecord, findings: List[Finding], scanner_statuses: Dict[str, str]) -> Dict[str, Any]:
    """Return the JSON-serializable report as a dict."""
    return {
        "schema": "darkscan.report.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "application": {
            "name": "DARKSCAN",
            "title": "DARKSCAN — APPLICATION SECURITY INTELLIGENCE",
            "version": "1.0.0",
        },
        "scan": record.to_dict(),
        "scanner_statuses": scanner_statuses,
        "scoring_methodology": methodology_text(),
        "owasp_summary": owasp_summary(findings),
        "cwe_summary": cwe_summary(findings),
        "findings": [f.to_dict() for f in findings],
    }


def write(report: Dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=False)
    return path
