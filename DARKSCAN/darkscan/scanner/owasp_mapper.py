"""OWASP Top 10 (2021) mapper.

Maps vulnerability detections to OWASP categories. The mapping is conservative:
we only assign a finding to an OWASP category when the rule that produced it
explicitly declared one (see :data:`vulnerability_detection._RULES`).
"""

from __future__ import annotations

from typing import Dict, List

# OWASP Top 10 2021 — short codes to full labels.
OWASP_2021: Dict[str, str] = {
    "A01": "A01:2021 — Broken Access Control",
    "A02": "A02:2021 — Cryptographic Failures",
    "A03": "A03:2021 — Injection",
    "A04": "A04:2021 — Insecure Design",
    "A05": "A05:2021 — Security Misconfiguration",
    "A06": "A06:2021 — Vulnerable and Outdated Components",
    "A07": "A07:2021 — Identification and Authentication Failures",
    "A08": "A08:2021 — Software and Data Integrity Failures",
    "A09": "A09:2021 — Security Logging and Monitoring Failures",
    "A10": "A10:2021 — Server-Side Request Forgery (SSRF)",
}

# Reverse: human-readable name -> short code
NAME_TO_CODE = {
    "broken access control": "A01",
    "cryptographic failures": "A02",
    "crypto": "A02",
    "injection": "A03",
    "sql injection": "A03",
    "xss": "A03",
    "command injection": "A03",
    "insecure design": "A04",
    "security misconfiguration": "A05",
    "debug mode": "A05",
    "vulnerable components": "A06",
    "outdated components": "A06",
    "authentication": "A07",
    "hardcoded credentials": "A07",
    "integrity failures": "A08",
    "deserialization": "A08",
    "logging": "A09",
    "ssrf": "A10",
}


def categorize(key: str) -> str:
    """Return the full OWASP label for ``key`` or empty string.

    Accepts either a short code (``A03``), a full label, or a lowercase
    keyword name (``sql injection``). Returns "" when no mapping applies.
    """
    if not key:
        return ""
    k = key.strip()
    if k in OWASP_2021:
        return OWASP_2021[k]
    low = k.lower()
    for name, code in NAME_TO_CODE.items():
        if name in low or low in name:
            return OWASP_2021[code]
    return ""


def all_categories() -> List[str]:
    return list(OWASP_2021.values())


def summarize(findings) -> List[Dict[str, object]]:
    """Group findings by OWASP label and return a list of summary dicts."""
    by_cat: Dict[str, Dict[str, object]] = {}
    for f in findings:
        cat = f.owasp or "Uncategorized"
        entry = by_cat.setdefault(cat, {
            "owasp": cat,
            "files": set(),
            "count": 0,
            "severity": "informational",
            "remediation": "",
        })
        entry["count"] = int(entry["count"]) + 1
        entry["files"].add(f.file_path)
        if _rank(f.severity) > _rank_by_name(str(entry["severity"])):
            entry["severity"] = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            entry["remediation"] = f.remediation
    # Convert file sets to counts.
    for e in by_cat.values():
        e["files"] = len(e["files"])  # type: ignore
    return list(by_cat.values())


def _rank(severity) -> int:
    if hasattr(severity, "value"):
        severity = severity.value
    return {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}.get(str(severity), 0)


def _rank_by_name(name: str) -> int:
    return _rank(name)
