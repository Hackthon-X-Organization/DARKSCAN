"""Risk-priority assessment (separate from the security score).

DARKSCAN's security score (see :mod:`darkscan.scanner.scoring`) measures the
overall project posture. This module answers a different question: *which
finding should a developer look at first?*

The priority is a transparent, rule-based tier (P1 = act now … P5 = backlog)
computed from information DARKSCAN actually has:

  - severity and confidence of the finding,
  - exploitability class (well-known exploitation primitives such as SQL
    injection, command injection, RCE, deserialization),
  - credential exposure (secrets),
  - known-exploited status for dependency advisories (CISA KEV, when the
    online enrichment ran),
  - EPSS exploitation probability (when the online enrichment ran).

The priority is NOT a CVSS score. CVSS bases are never fabricated: if no
advisory data is available the corresponding factor is reported as missing
intelligence rather than guessed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from darkscan.models import Confidence, DependencyFinding, Finding

# CWEs of well-known, directly exploitable primitives.
HIGHLY_EXPLOITABLE_CWES = {
    "CWE-89",   # SQL injection
    "CWE-78",   # OS command injection
    "CWE-94",   # code injection
    "CWE-95",   # eval injection
    "CWE-502",  # deserialization
    "CWE-22",   # path traversal
    "CWE-611",  # XXE
    "CWE-918",  # SSRF
}


@dataclass
class RiskPriority:
    """Result of the priority assessment for one finding."""

    level: str            # "P1".."P5"
    score: int            # 0-100 internal ranking weight (NOT CVSS)
    reasons: List[str] = field(default_factory=list)
    missing_intelligence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "level": self.level,
            "score": self.score,
            "reasons": self.reasons,
            "missing_intelligence": self.missing_intelligence,
        }


def assess(finding: Finding) -> RiskPriority:
    """Compute the risk-priority tier for a single finding."""
    score = 0
    reasons: List[str] = []
    missing: List[str] = []

    # --- severity ------------------------------------------------------
    sev_scores = {"critical": 55, "high": 40, "medium": 18, "low": 6, "informational": 1}
    score += sev_scores.get(finding.severity.value, 1)
    reasons.append(f"severity={finding.severity.value}")

    # --- confidence ------------------------------------------------------
    conf_mult = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.85, Confidence.LOW: 0.6}
    mult = conf_mult.get(finding.confidence, 0.85)
    if mult < 1.0:
        reasons.append(f"confidence={finding.confidence.value} (score reduced)")
    score = int(score * mult)

    # --- exploitability class -------------------------------------------
    if finding.cwe in HIGHLY_EXPLOITABLE_CWES:
        score += 20
        reasons.append(f"directly exploitable class ({finding.cwe})")

    # --- secrets --------------------------------------------------------
    if finding.category == "secret":
        score += 20
        reasons.append("exposed credential")

    # --- dependency-specific intelligence (only real data used) ---------
    if isinstance(finding, DependencyFinding):
        if finding.known_exploited == "yes":
            score += 35
            reasons.append("listed in CISA Known Exploited Vulnerabilities (KEV)")
        elif finding.known_exploited == "unknown":
            missing.append("KEV status not checked (offline scan or enrichment unavailable)")
        epss = finding.epss_score
        if epss:
            try:
                value = float(epss)
                score += min(15, int(value * 15))
                reasons.append(f"EPSS exploitation probability {epss}")
            except ValueError:
                missing.append("EPSS value unreadable")
        else:
            missing.append("EPSS probability unavailable (offline scan or enrichment not run)")
        if not finding.fixed_version:
            missing.append("no fixed version known for this advisory")

    score = max(0, min(100, score))

    if score >= 75:
        level = "P1"
    elif score >= 55:
        level = "P2"
    elif score >= 35:
        level = "P3"
    elif score >= 15:
        level = "P4"
    else:
        level = "P5"

    return RiskPriority(level=level, score=score, reasons=reasons, missing_intelligence=missing)


def assess_all(findings: List[Finding]) -> List[Dict[str, object]]:
    """Assess every finding and return a JSON-serializable summary list
    (one entry per finding with enough context to locate it)."""
    out: List[Dict[str, object]] = []
    for f in findings:
        rp = assess(f)
        entry = {
            "fingerprint": f.fingerprint,
            "title": f.title,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "severity": f.severity.value,
            "confidence": f.confidence.value,
            "scanner": f.scanner,
        }
        entry.update(rp.to_dict())
        out.append(entry)
    return out


def distribution(findings: List[Finding]) -> Dict[str, int]:
    """Count findings per priority level (P1..P5)."""
    dist = {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "P5": 0}
    for f in findings:
        dist[assess(f).level] += 1
    return dist


def explanation_text() -> str:
    return (
        "Risk priority is a triage tier (P1 = act now, P5 = backlog) computed "
        "from severity, confidence, exploitability class, credential exposure "
        "and — when available — CISA KEV status and EPSS probability. It is "
        "NOT a CVSS score; CVSS/EPSS values are only shown when a real "
        "advisory source provided them, and missing intelligence is listed "
        "explicitly for each finding."
    )
