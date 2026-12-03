"""SARIF 2.1.0 report generator.

SARIF (Static Analysis Results Interchange Format) is the standard format
consumed by GitHub Code Scanning, Azure DevOps, and other platforms.

Reference: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from darkscan import __version__
from darkscan.config import APP_NAME
from darkscan.models import Finding, ScanRecord, Severity


_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFORMATIONAL: "none",
}


def generate(record: ScanRecord, findings: List[Finding]) -> Dict[str, Any]:
    # Group findings by (scanner, rule_title) so each becomes a Rule entry.
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for i, f in enumerate(findings):
        # Prefer the stable rule identifier; fall back to the title (the
        # historical behavior) when a scanner did not provide a rule id.
        rule_id = f.rule_id or f.title or f.scanner
        rule_key = hashlib.sha1(f"{f.scanner}|{rule_id}".encode("utf-8")).hexdigest()[:12]
        if rule_key not in rules:
            rules[rule_key] = {
                "id": rule_id[:200],
                "name": (f.title or "darkscan-finding")[:200],
                "shortDescription": {"text": (f.title or "darkscan finding")[:200]},
                "fullDescription": {"text": (f.description or "")[:1500]},
                "helpUri": f.references[0] if f.references else "",
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "note")},
                "properties": {
                    "tags": [t for t in (f.scanner, f.category, f.cwe) if t],
                    "precision": f.confidence.value,
                },
            }
        result = {
            "ruleId": rule_id[:200],
            "ruleIndex": list(rules.keys()).index(rule_key),
            "level": _SARIF_LEVEL.get(f.severity, "note"),
            "message": {"text": f.description or f.title},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {
                            "startLine": max(1, f.line_number),
                        },
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            "properties": {
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "scanner": f.scanner,
                "category": f.category,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "cve": f.cve,
                "status": f.status.value,
                "remediation": f.remediation,
            },
        }
        results.append(result)

    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": APP_NAME,
                        "version": __version__,
                        "informationUri": "https://github.com/darkscan/darkscan",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": record.started_at,
                        "endTimeUtc": record.finished_at,
                    }
                ],
            }
        ],
        "properties": {
            "scan_id": record.scan_id,
            "project_name": record.project_name,
            "project_path": record.project_path,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
    }


def write(report: Dict[str, Any], path: Path) -> Path:
    import json
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return path
