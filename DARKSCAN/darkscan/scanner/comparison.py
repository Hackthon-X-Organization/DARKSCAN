"""Scan comparison engine.

Compares two :class:`ScanRecord` + their findings and produces a structured
diff: new findings, fixed findings, remaining findings, severity changes,
confidence changes, new/removed dependencies, and score delta.

The comparison uses :attr:`Finding.fingerprint` which is stable across scans
(scanner + rule title + path-tail + line). Trivial line-content changes do
NOT change the fingerprint.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from darkscan.models import Finding, ScanRecord
from darkscan.scanner.scoring import score_change


@dataclass
class ComparisonResult:
    baseline_scan_id: str
    current_scan_id: str
    new_findings: List[Finding] = field(default_factory=list)
    fixed_findings: List[Finding] = field(default_factory=list)
    remaining_findings: List[Finding] = field(default_factory=list)
    severity_changes: List[Dict] = field(default_factory=list)
    confidence_changes: List[Dict] = field(default_factory=list)
    new_dependencies: List[Finding] = field(default_factory=list)
    removed_dependencies: List[Finding] = field(default_factory=list)
    score_delta: int = 0
    score_direction: str = "unchanged"

    @property
    def summary(self) -> Dict[str, int]:
        return {
            "new": len(self.new_findings),
            "fixed": len(self.fixed_findings),
            "remaining": len(self.remaining_findings),
            "new_dependencies": len(self.new_dependencies),
            "removed_dependencies": len(self.removed_dependencies),
            "score_delta": self.score_delta,
        }


def compare(
    baseline: ScanRecord,
    baseline_findings: List[Finding],
    current: ScanRecord,
    current_findings: List[Finding],
) -> ComparisonResult:
    base_by_fp: Dict[str, Finding] = {f.fingerprint: f for f in baseline_findings}
    cur_by_fp: Dict[str, Finding] = {f.fingerprint: f for f in current_findings}

    new_fps = set(cur_by_fp) - set(base_by_fp)
    fixed_fps = set(base_by_fp) - set(cur_by_fp)
    remaining_fps = set(cur_by_fp) & set(base_by_fp)

    new_findings = [cur_by_fp[fp] for fp in new_fps]
    fixed_findings = [base_by_fp[fp] for fp in fixed_fps]
    remaining_findings = [cur_by_fp[fp] for fp in remaining_fps]

    severity_changes: List[Dict] = []
    confidence_changes: List[Dict] = []
    for fp in remaining_fps:
        b = base_by_fp[fp]
        c = cur_by_fp[fp]
        if b.severity != c.severity:
            severity_changes.append({
                "fingerprint": fp,
                "title": c.title,
                "file": c.file_path,
                "from": b.severity.value,
                "to": c.severity.value,
            })
        if b.confidence != c.confidence:
            confidence_changes.append({
                "fingerprint": fp,
                "title": c.title,
                "file": c.file_path,
                "from": b.confidence.value,
                "to": c.confidence.value,
            })

    new_deps = [f for f in new_findings if f.category == "dependency"]
    removed_deps = [f for f in fixed_findings if f.category == "dependency"]

    delta, direction = score_change(baseline.security_score, current.security_score)

    return ComparisonResult(
        baseline_scan_id=baseline.scan_id,
        current_scan_id=current.scan_id,
        new_findings=new_findings,
        fixed_findings=fixed_findings,
        remaining_findings=remaining_findings,
        severity_changes=severity_changes,
        confidence_changes=confidence_changes,
        new_dependencies=new_deps,
        removed_dependencies=removed_deps,
        score_delta=delta,
        score_direction=direction,
    )
