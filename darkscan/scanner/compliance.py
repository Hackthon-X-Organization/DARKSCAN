"""Compliance framework mapping (additive in v1.1).

Maps DARKSCAN findings onto security frameworks so teams can see coverage
and gaps.  Supported frameworks:

  - OWASP Top 10:2021           (direct from the finding's OWASP field)
  - OWASP ASVS 4.0              (curated CWE → ASVS chapter mapping)
  - CWE Top 25 (2023)           (curated CWE list)
  - NIST SSDF v1.1 (SP 800-218) (practice mapping by weakness category)
  - PCI DSS v4.0                (curated CWE → requirement mapping)
  - ISO/IEC 27001:2022 Annex A  (curated CWE → control mapping)
  - CIS Benchmarks (Docker)     (container findings → benchmark sections)

HONESTY NOTE: automated mapping shows WHERE detected weaknesses intersect
framework controls.  It is NOT evidence of certification or compliance —
that always requires an audit.  Unmapped findings are counted explicitly
instead of being silently dropped.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from darkscan.models import Finding

# ---------------------------------------------------------------------------
# Framework control tables (curated — deliberately not exhaustive)
# ---------------------------------------------------------------------------

_ASVS_BY_CWE: Dict[str, List[str]] = {
    "CWE-20": ["V5.1"], "CWE-22": ["V12.3", "V1.5"], "CWE-78": ["V5.2"],
    "CWE-79": ["V5.3"], "CWE-89": ["V5.3"], "CWE-95": ["V5.2"],
    "CWE-200": ["V1.8"], "CWE-250": ["V4.2"], "CWE-269": ["V4.1"],
    "CWE-284": ["V4.1"], "CWE-287": ["V2.1"], "CWE-295": ["V9.1"],
    "CWE-306": ["V4.1"], "CWE-311": ["V6.2"], "CWE-319": ["V9.1"],
    "CWE-324": ["V9.2"], "CWE-327": ["V6.2"], "CWE-330": ["V6.3"],
    "CWE-345": ["V1.5"], "CWE-384": ["V3.5"], "CWE-430": ["V5.3"],
    "CWE-471": ["V1.5"], "CWE-502": ["V5.4"], "CWE-522": ["V6.2"],
    "CWE-538": ["V14.3"], "CWE-548": ["V14.3"], "CWE-601": ["V5.1"],
    "CWE-611": ["V5.5"], "CWE-732": ["V4.1"], "CWE-770": ["V1.5"],
    "CWE-798": ["V2.7", "V6.4"], "CWE-918": ["V12.4"], "CWE-942": ["V14.4"],
    "CWE-1004": ["V3.3"], "CWE-1021": ["V14.4"], "CWE-1104": ["V14.1"],
}

_CWE_TOP25_2023 = {
    "CWE-78", "CWE-79", "CWE-89", "CWE-20", "CWE-22", "CWE-352", "CWE-434",
    "CWE-862", "CWE-471", "CWE-284", "CWE-798", "CWE-306", "CWE-522",
    "CWE-863", "CWE-918", "CWE-611", "CWE-502", "CWE-732", "CWE-639",
    "CWE-94", "CWE-190", "CWE-1284", "CWE-400", "CWE-113", "CWE-77",
}

_PCI_BY_CWE: Dict[str, List[str]] = {
    "CWE-89": ["6.5.1"], "CWE-79": ["6.5.1"], "CWE-78": ["6.5.1"],
    "CWE-94": ["6.5.1"], "CWE-502": ["6.5.1"], "CWE-611": ["6.5.1"],
    "CWE-798": ["8.6.1"], "CWE-327": ["4.2.1"], "CWE-326": ["4.2.1"],
    "CWE-319": ["4.2.1"], "CWE-311": ["4.2.1"], "CWE-287": ["8.2.1"],
    "CWE-306": ["7.2.1"], "CWE-284": ["7.2.1"], "CWE-732": ["7.2.1"],
    "CWE-200": ["6.4.3"], "CWE-601": ["6.4.3"], "CWE-538": ["6.4.3"],
    "CWE-1104": ["6.3.3"], "CWE-330": ["4.2.1", "6.2.1"],
    "CWE-22": ["6.5.1", "1.3.4"], "CWE-918": ["6.5.1"],
    "CWE-95": ["6.5.1"], "CWE-639": ["7.2.1"],
}

_ISO_BY_CWE: Dict[str, List[str]] = {
    "CWE-89": ["A.8.28"], "CWE-79": ["A.8.28"], "CWE-78": ["A.8.28"],
    "CWE-94": ["A.8.28"], "CWE-95": ["A.8.28"], "CWE-502": ["A.8.28"],
    "CWE-798": ["A.5.17", "A.8.28"], "CWE-327": ["A.8.24"], "CWE-311": ["A.8.24"],
    "CWE-319": ["A.8.24"], "CWE-287": ["A.5.17", "A.8.5"], "CWE-306": ["A.8.3"],
    "CWE-284": ["A.8.3"], "CWE-732": ["A.8.3"], "CWE-269": ["A.8.2"],
    "CWE-250": ["A.8.2"], "CWE-200": ["A.5.12", "A.8.28"], "CWE-538": ["A.8.28"],
    "CWE-1104": ["A.8.28", "A.8.30"], "CWE-22": ["A.8.28"], "CWE-918": ["A.8.28"],
    "CWE-611": ["A.8.28"], "CWE-330": ["A.8.24"], "CWE-295": ["A.8.24"],
    "CWE-324": ["A.8.24"],
}

# Category-based mapping for frameworks without per-CWE tables.
_NIST_SSDF_BY_SCANNER: Dict[str, List[str]] = {
    "taint_analysis": ["PW.7", "PW.8"], "vulnerability_detection": ["PW.7", "PW.8"],
    "bug_detection": ["PW.7"], "static_analysis": ["PW.7"],
    "secret_scanner": ["PO.5", "PS.2"], "git_history": ["PO.5", "PS.2"],
    "gitleaks": ["PO.5", "PS.2"], "dependency_scanner": ["PW.4.2"],
    "osv": ["PW.4.2"], "container_security": ["PS.1"], "iac_security": ["PS.1"],
    "bandit": ["PW.7"], "semgrep": ["PW.7"], "ruff": ["PW.7"],
    "eslint": ["PW.7"], "custom_rules": ["PW.7"], "web_dast": ["PW.8", "PW.9"],
    "api_security": ["PW.8"], "attack_surface": ["PO.2"],
}

_CIS_DOCKER_BY_RULE: Dict[str, List[str]] = {
    "CONT-PRIVILEGED": ["5.25"], "CONT-DOCKER-SOCK": ["5.25"],
    "CONT-COMPOSE-ROOT": ["4.1"], "CONT-NO-USER": ["4.1"],
    "VULN-DOCKER-ROOT-USER": ["4.1"], "CONT-SECRET-ENV": ["4.6"],
    "CONT-CAP-ALL": ["5.25"], "CONT-LATEST-TAG": ["4.6"],
    "IAC-K8S-PRIVILEGED": ["5.7 (K8s)"], "IAC-K8S-ROOT": ["5.7 (K8s)"],
    "IAC-K8S-HOSTPATH": ["5.7 (K8s)"], "IAC-K8S-NO-LIMITS": ["5.17 (K8s)"],
}

_FRAMEWORK_INFO = {
    "owasp_top10": {
        "name": "OWASP Top 10:2021",
        "note": "Mapped directly from each finding's OWASP category field.",
    },
    "owasp_asvs": {
        "name": "OWASP ASVS 4.0 (curated mapping)",
        "note": "Curated CWE→ASVS chapter mapping for the most common weaknesses; "
                "not a full ASVS verification.",
    },
    "cwe_top25": {
        "name": "CWE Top 25 Most Dangerous Software Weaknesses (2023)",
        "note": "Counts findings whose CWE is in the 2023 Top 25 list.",
    },
    "nist_ssdf": {
        "name": "NIST SSDF v1.1 (SP 800-218)",
        "note": "Practices mapped by scanner category (PW = produce well-secured "
                "software, PS = protect software, PO = prepare the organization).",
    },
    "pci_dss": {
        "name": "PCI DSS v4.0 (curated mapping)",
        "note": "Curated CWE→requirement mapping; automated scanning alone does "
                "NOT satisfy PCI DSS assessment requirements.",
    },
    "iso27001": {
        "name": "ISO/IEC 27001:2022 Annex A (curated mapping)",
        "note": "Curated CWE→control mapping; informational only.",
    },
    "cis_docker": {
        "name": "CIS Benchmarks (Docker/Kubernetes selections)",
        "note": "Container and IaC findings mapped to relevant CIS sections.",
    },
}


@dataclass
class ControlResult:
    control_id: str
    findings: List[Finding] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.findings)


@dataclass
class FrameworkResult:
    key: str
    name: str
    note: str
    controls: Dict[str, ControlResult] = field(default_factory=dict)
    mapped_findings: int = 0
    unmapped_findings: int = 0
    total_findings: int = 0


def frameworks() -> List[Dict[str, str]]:
    """Framework metadata for UI selectors."""
    return [{"key": k, "name": v["name"], "note": v["note"]}
            for k, v in _FRAMEWORK_INFO.items()]


def map_framework(key: str, findings: List[Finding]) -> FrameworkResult:
    info = _FRAMEWORK_INFO.get(key)
    if info is None:
        raise ValueError(f"unknown framework: {key}")
    result = FrameworkResult(key=key, name=info["name"], note=info["note"])
    result.total_findings = len(findings)

    for f in findings:
        mapped = False
        if key == "owasp_top10":
            if f.owasp:
                code = f.owasp.split(" ")[0]
                result.controls.setdefault(code, ControlResult(code)).findings.append(f)
                mapped = True
        elif key == "cwe_top25":
            cwe = (f.cwe or "").split(",")[0].strip()
            if cwe in _CWE_TOP25_2023:
                result.controls.setdefault(cwe, ControlResult(cwe)).findings.append(f)
                mapped = True
        elif key == "owasp_asvs":
            cwe = (f.cwe or "").split(",")[0].strip()
            for chap in _ASVS_BY_CWE.get(cwe, []):
                result.controls.setdefault(chap, ControlResult(chap)).findings.append(f)
                mapped = True
        elif key == "pci_dss":
            cwe = (f.cwe or "").split(",")[0].strip()
            for req in _PCI_BY_CWE.get(cwe, []):
                result.controls.setdefault(req, ControlResult(req)).findings.append(f)
                mapped = True
        elif key == "iso27001":
            cwe = (f.cwe or "").split(",")[0].strip()
            for ctrl in _ISO_BY_CWE.get(cwe, []):
                result.controls.setdefault(ctrl, ControlResult(ctrl)).findings.append(f)
                mapped = True
        elif key == "nist_ssdf":
            for practice in _NIST_SSDF_BY_SCANNER.get(f.scanner, []):
                result.controls.setdefault(practice, ControlResult(practice)).findings.append(f)
                mapped = True
        elif key == "cis_docker":
            for bench in _CIS_DOCKER_BY_RULE.get(f.rule_id, []):
                result.controls.setdefault(bench, ControlResult(bench)).findings.append(f)
                mapped = True
        if mapped:
            result.mapped_findings += 1
        else:
            result.unmapped_findings += 1
    return result


def map_all(findings: List[Finding]) -> Dict[str, FrameworkResult]:
    return {key: map_framework(key, findings) for key in _FRAMEWORK_INFO}


def to_dict(result: FrameworkResult) -> Dict[str, Any]:
    """JSON-ready representation (used by reports and the GUI)."""
    return {
        "key": result.key,
        "name": result.name,
        "note": result.note,
        "total_findings": result.total_findings,
        "mapped_findings": result.mapped_findings,
        "unmapped_findings": result.unmapped_findings,
        "controls": {
            cid: {
                "control_id": cid,
                "count": c.count,
                "findings": [
                    {
                        "title": f.title, "severity": f.severity.value,
                        "file_path": f.file_path, "line_number": f.line_number,
                        "rule_id": f.rule_id,
                    }
                    for f in c.findings[:50]
                ],
            }
            for cid, c in sorted(result.controls.items())
        },
    }


DISCLAIMER = (
    "These mappings show where detected weaknesses intersect framework "
    "controls. Automated scan results are NOT evidence of compliance or "
    "certification — formal attestation requires a qualified audit."
)
