"""Unified data model for DARKSCAN findings.

Every scanning engine (built-in or external) MUST normalize its output to
:class:`Finding` (or one of the specialized subclasses) so that the GUI, the
report generators, the database layer and the comparison engine can treat all
findings uniformly.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List

# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        v = (value or "").strip().lower()
        for s in cls:
            if s.value == v:
                return s
        # Tolerate variants emitted by external scanners.
        if v in ("info", "note"):
            return cls.INFORMATIONAL
        if v in ("warn", "warning"):
            return cls.LOW
        if v in ("error",):
            return cls.HIGH
        return cls.INFORMATIONAL

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
        }
        return order[self]

    def color(self) -> str:
        return {
            Severity.CRITICAL: "#ff0044",
            Severity.HIGH: "#ff4400",
            Severity.MEDIUM: "#ffcc00",
            Severity.LOW: "#00ccff",
            Severity.INFORMATIONAL: "#888888",
        }[self]


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @classmethod
    def from_str(cls, value: str) -> "Confidence":
        v = (value or "").strip().lower()
        for c in cls:
            if c.value == v:
                return c
        return cls.MEDIUM

    @property
    def rank(self) -> int:
        """Numeric strength of the confidence (used by dedup/scoring)."""
        order = {
            Confidence.HIGH: 3,
            Confidence.MEDIUM: 2,
            Confidence.LOW: 1,
        }
        return order[self]


class FindingStatus(str, Enum):
    OPEN = "open"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    FIXED = "fixed"

    @classmethod
    def from_str(cls, value: str) -> "FindingStatus":
        v = (value or "").strip().lower()
        for s in cls:
            if s.value == v:
                return s
        return cls.OPEN


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """The unified finding data model."""

    title: str
    description: str
    file_path: str
    line_number: int = 0
    code_snippet: str = ""
    severity: Severity = Severity.INFORMATIONAL
    confidence: Confidence = Confidence.MEDIUM
    scanner: str = "darkscan"
    category: str = ""  # e.g. "security", "bug", "secret", "dependency"
    rule_id: str = ""  # stable rule identifier, e.g. "VULN-SQL-INJECT-PY"
    cwe: str = ""  # e.g. "CWE-89"
    owasp: str = ""  # e.g. "A01:2021-Broken Access Control"
    cve: str = ""
    technical_explanation: str = ""
    potential_impact: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    language: str = ""
    status: FindingStatus = FindingStatus.OPEN
    comment: str = ""
    # Internal: stable fingerprint used by the comparison engine.
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.severity, str):
            self.severity = Severity.from_str(self.severity)
        if isinstance(self.confidence, str):
            self.confidence = Confidence.from_str(self.confidence)
        if isinstance(self.status, str):
            self.status = FindingStatus.from_str(self.status)
        if not self.fingerprint:
            self.fingerprint = self._compute_fingerprint()

    def _compute_fingerprint(self) -> str:
        # Stable across runs: scanner + rule title + relative-ish path + line.
        # We deliberately do NOT include the line content so trivial
        # whitespace changes do not break the comparison.
        path_norm = self.file_path.replace("\\", "/")
        # Keep only the last 3 path components for portability across machines.
        parts = path_norm.split("/")
        path_short = "/".join(parts[-3:]) if len(parts) >= 3 else path_norm
        key = f"{self.scanner}|{self.title}|{path_short}|{self.line_number}"
        return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]

    @property
    def context_fingerprint(self) -> str:
        """Location-tolerant identity used to correlate "moved" findings.

        Hashes the rule identity (rule_id when available, else the title) plus
        the normalized code content of the snippet, WITHOUT line numbers or
        leading whitespace. Moving the code up or down a few lines keeps this
        value stable, while the primary ``fingerprint`` changes.

        This is computed on demand and is NOT persisted; the database schema
        and the primary fingerprint are untouched for backward compatibility.
        """
        rule = self.rule_id or self.title
        normalized = "\n".join(_normalize_snippet_line(l) for l in (self.code_snippet or "").splitlines())
        normalized = _RE_WHITESPACE.sub(" ", normalized).strip()
        if not normalized:
            return ""
        key = f"ctx|{rule}|{normalized[:400]}"
        return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        # Accept both enum strings and plain strings; __post_init__ normalizes.
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


# ---------------------------------------------------------------------------
# Specialized finding types (subclass Finding for ergonomics, but share schema)
# ---------------------------------------------------------------------------


@dataclass
class SecretFinding(Finding):
    """A finding whose ``title`` describes the kind of secret detected.

    The actual secret value is NEVER stored on the object; only the masked
    form is kept. This avoids leaking credentials into the database or
    reports.
    """

    masked_value: str = ""
    secret_type: str = ""

    def __post_init__(self) -> None:
        super().__post_init__()
        if not self.category:
            self.category = "secret"
        if not self.rule_id:
            self.rule_id = self.secret_type


@dataclass
class DependencyFinding(Finding):
    """A vulnerable dependency finding."""

    package: str = ""
    installed_version: str = ""
    vulnerable_range: str = ""
    fixed_version: str = ""
    source: str = ""  # e.g. "osv", "manual"
    # Optional exploitability intelligence. Both default to "unknown" so the
    # UI can distinguish "not checked" from "checked and clean". Values are
    # only populated from real advisory data (EPSS / CISA KEV); never guessed.
    known_exploited: str = "unknown"  # "yes" | "no" | "unknown"
    epss_score: str = ""              # e.g. "0.9712" or "" when unavailable
    # Reachability of the vulnerable package from the scanned code
    # (additive in v1.1): "yes" | "no" | "unknown".
    reachable: str = "unknown"
    reachability_evidence: str = ""

    def __post_init__(self) -> None:
        super().__post_init__()
        if not self.category:
            self.category = "dependency"


# ---------------------------------------------------------------------------
# Scan record (database row)
# ---------------------------------------------------------------------------


_RE_WHITESPACE = re.compile(r"\s+")
_RE_SNIPPET_PREFIX = re.compile(r"^>??>?\s*\d+\s*:\s?")


def _normalize_snippet_line(line: str) -> str:
    """Strip the '>>  42: ' style prefix added by snippet_from_lines."""
    return _RE_SNIPPET_PREFIX.sub("", line).strip()


@dataclass
class ScanRecord:
    """High-level scan metadata. Findings live in a separate table."""

    scan_id: str  # UUID
    project_name: str
    project_path: str
    started_at: str  # ISO8601
    finished_at: str
    duration_seconds: float
    profile: str
    files_discovered: int
    files_analyzed: int
    files_skipped: int
    files_failed: int
    security_score: int
    risk_level: str
    findings_critical: int = 0
    findings_high: int = 0
    findings_medium: int = 0
    findings_low: int = 0
    findings_informational: int = 0
    scanners_used: str = ""
    scanners_unavailable: str = ""
    report_paths: str = ""  # JSON-encoded dict {"pdf": "...", "html": "..."}
    config_snapshot: str = ""  # JSON-encoded settings
    notes: str = ""
    # Outcome of the run: "success" | "failed" | "cancelled".  Added
    # additively in v1.1; rows written by older versions default to
    # "success" via the database column default, so history stays intact.
    status: str = "success"
    error_message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanRecord":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


# ---------------------------------------------------------------------------
# Masking helper (used everywhere secrets might appear)
# ---------------------------------------------------------------------------

_MASK_RE = re.compile(r"(?P<first>.{1,4})(?P<middle>.*?)(?P<last>.{1,4})$")


def mask_secret(value: str) -> str:
    """Mask a secret for display, logs and reports.

    The first 2-4 chars and the last 4 chars are kept; the middle is replaced
    by asterisks. Very short secrets are entirely masked.

    Examples:
        sk-abc1234567890xyz      -> sk-************0xyz
        AKIAIOSFODNN7EXAMPLE     -> AKIA***********MPLE
        x                        -> ****
    """
    if not value:
        return ""
    # Strip whitespace which is almost never part of the secret itself.
    v = value.strip()
    if len(v) <= 8:
        return "*" * len(v)
    if len(v) <= 16:
        keep_first, keep_last = 2, 2
    elif len(v) <= 40:
        keep_first, keep_last = 4, 4
    else:
        keep_first, keep_last = 6, 4
    first = v[:keep_first]
    last = v[-keep_last:]
    middle_len = len(v) - keep_first - keep_last
    return f"{first}{'*' * middle_len}{last}"
