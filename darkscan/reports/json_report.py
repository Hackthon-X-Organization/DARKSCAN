"""JSON report generator.

The JSON report is the canonical structured artifact. It contains everything
the PDF and HTML reports contain, in machine-readable form. SARIF is a
separate, more constrained format for code-scanning platforms.

The report never contains raw secret values: findings are already masked at
construction time and the pipeline-wide scrub runs before persistence.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from darkscan import __version__
from darkscan.config import APP_NAME
from darkscan.models import Finding, ScanRecord
from darkscan.scanner.cwe_mapper import summarize as cwe_summary
from darkscan.scanner.compliance import DISCLAIMER as COMPLIANCE_DISCLAIMER
from darkscan.scanner.compliance import map_all as compliance_map_all
from darkscan.scanner.compliance import to_dict as compliance_to_dict
from darkscan.scanner.owasp_mapper import summarize as owasp_summary
from darkscan.scanner.risk_priority import assess_all, distribution, explanation_text
from darkscan.scanner.scoring import methodology_text


def generate(record: ScanRecord, findings: List[Finding], scanner_statuses: Dict[str, str]) -> Dict[str, Any]:
    """Return the JSON-serializable report as a dict."""
    unavailable = sorted(k for k, v in scanner_statuses.items() if "error" in v or v == "disabled")
    return {
        "schema": "darkscan.report.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "application": {
            "name": APP_NAME,
            "title": "DARKSCAN — APPLICATION SECURITY INTELLIGENCE",
            "version": __version__,
        },
        "scan": record.to_dict(),
        "scanner_statuses": scanner_statuses,
        "unavailable_integrations": unavailable,
        "risk_priorities": {
            "explanation": explanation_text(),
            "distribution": distribution(findings),
            "findings": assess_all(findings),
        },
        "scoring_methodology": methodology_text(),
        "owasp_summary": owasp_summary(findings),
        "cwe_summary": cwe_summary(findings),
        "compliance": {
            "disclaimer": COMPLIANCE_DISCLAIMER,
            "frameworks": {
                key: compliance_to_dict(result)
                for key, result in compliance_map_all(findings).items()
            },
        },
        "findings": [f.to_dict() for f in findings],
        "limitations": _limitations(record, scanner_statuses),
    }


def _limitations(record: ScanRecord, scanner_statuses: Dict[str, str]) -> List[str]:
    unavailable = sorted(k for k, v in scanner_statuses.items() if "error" in v or v == "disabled")
    items = [
        "Static analysis cannot detect runtime-only vulnerabilities that depend on data flow or environment state.",
        "External scanners were invoked only when installed and enabled by the chosen scan profile.",
        "Dependency checks use a curated local advisory database unless OSV online lookup was explicitly enabled.",
        "DARKSCAN never executes scanned source code; findings are based on static patterns and metadata.",
        "CVE identifiers are only included when a real advisory applies. They are never invented.",
        "The security score is a heuristic risk indicator. It is NOT a guarantee that the application is secure.",
        "The risk-priority tier is a triage aid, not a CVSS score. KEV/EPSS intelligence is included only when "
        "online checks were enabled and the services responded; otherwise it is listed as missing.",
        "Full AST/taint analysis is implemented for Python; other languages are covered by regex-based "
        "heuristic scanning (see docs/USER_GUIDE.md for per-language analysis levels).",
    ]
    if unavailable:
        items.append("Engines not available for this scan: " + ", ".join(unavailable) + ".")
    return items


def write(report: Dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=False)
    return path
