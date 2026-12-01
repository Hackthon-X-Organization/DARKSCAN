"""Transparent project security scoring.

Methodology (documented in docs/SCORING_METHODOLOGY.md):

  - Start from 100.
  - Subtract points per finding according to :data:`config.SEVERITY_WEIGHTS`.
  - Weighted subtraction: subtract a per-severity weight times a count-based
    decay factor so that the first few findings of a severity hurt most.
  - Cap the deduction so the floor is 0.
  - Clamp to [0, 100].

The decay factor for severity S with weight W and count N is::

    penalty(S) = W * min(N, ceil(100 / W)) + 0.4 * W * max(0, N - ceil(100 / W))

i.e. each of the first ~ceil(100/W) findings costs the full weight, and
each additional finding only costs 40% of the weight, so a project with
hundreds of low-severity findings is not automatically scored 0.

This score is a heuristic risk indicator, NOT a guarantee that the project
is secure.
"""

from __future__ import annotations

import math
from typing import Dict, List, Tuple

from darkscan.config import RISK_BANDS, SEVERITY_WEIGHTS
from darkscan.models import Finding, Severity


def compute_score(findings: List[Finding]) -> Tuple[int, Dict[str, int]]:
    """Return ``(score, breakdown)`` where breakdown is a per-severity count."""
    counts: Dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.INFORMATIONAL.value: 0,
    }
    for f in findings:
        if f.status.value != "open":
            continue  # dismissed findings don't affect the score
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    deduction = 0
    for sev, weight in SEVERITY_WEIGHTS.items():
        n = counts.get(sev, 0)
        if n == 0:
            continue
        full_count = math.ceil(100 / weight) if weight else 0
        full_part = min(n, full_count) * weight
        overflow = max(0, n - full_count)
        overflow_part = int(0.4 * weight * overflow)
        deduction += full_part + overflow_part

    score = max(0, 100 - deduction)
    return score, counts


def risk_band_for(score: int) -> str:
    for threshold, label, _color in RISK_BANDS:
        if score >= threshold:
            return label
    return "Critical"


def color_for(score: int) -> str:
    for threshold, _label, color in RISK_BANDS:
        if score >= threshold:
            return color
    return "#ff0044"


def score_change(previous: int, current: int) -> Tuple[int, str]:
    """Return ``(delta, direction)`` where direction is up/down/unchanged."""
    delta = current - previous
    if delta > 0:
        return delta, "improved"
    if delta < 0:
        return delta, "declined"
    return 0, "unchanged"


def methodology_text() -> str:
    return (
        "DARKSCAN Security Score Methodology\n"
        "====================================\n\n"
        "The score is an integer in [0, 100] computed as 100 minus a weighted "
        "deduction per finding.\n\n"
        "Per-severity weights:\n"
        f"  critical       = {SEVERITY_WEIGHTS['critical']}\n"
        f"  high           = {SEVERITY_WEIGHTS['high']}\n"
        f"  medium         = {SEVERITY_WEIGHTS['medium']}\n"
        f"  low            = {SEVERITY_WEIGHTS['low']}\n"
        f"  informational  = {SEVERITY_WEIGHTS['informational']}\n\n"
        "Each of the first ceil(100/weight) findings of a severity costs the "
        "full weight; each additional finding of that severity costs only 40% "
        "of the weight. This prevents a project with many low-severity "
        "findings from being scored 0.\n\n"
        "Dismissed findings (false positive, accepted risk, fixed) do NOT "
        "count toward the deduction.\n\n"
        "Risk bands:\n"
        "  80-100  Low\n"
        "  60-79   Moderate\n"
        "  40-59   Elevated\n"
        "  20-39   High\n"
        "  0-19    Critical\n\n"
        "This score is a heuristic risk indicator. It is NOT a guarantee "
        "that the application is secure."
    )
