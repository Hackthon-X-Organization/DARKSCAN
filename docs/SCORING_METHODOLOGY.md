# DARKSCAN — Security Score Methodology

DARKSCAN computes a project security score in the range **0 to 100**. The
score is a **heuristic risk indicator**, NOT a guarantee that the
application is secure.

## Formula

```
score = max(0, 100 - deduction)
```

where `deduction` is the sum of per-severity penalties, and each
per-severity penalty is computed with a decay factor so that the first
few findings of a severity hurt the score more than later ones.

### Per-severity weights

| Severity       | Weight |
|----------------|--------|
| Critical       | 25     |
| High           | 12     |
| Medium         | 5      |
| Low            | 2      |
| Informational  | 1      |

### Decay factor

For severity `S` with weight `W` and `N` findings:

```
full_count    = ceil(100 / W)
full_part     = min(N, full_count) * W
overflow      = max(0, N - full_count)
overflow_part = 0.4 * W * overflow
penalty(S)    = full_part + overflow_part
```

The first `ceil(100 / W)` findings each cost the full weight. After that,
each additional finding only costs 40% of the weight. This means a project
with 200 low-severity findings (e.g. lint warnings) will not automatically
be scored 0.

### Example calculation

A project with:

- 2 critical findings
- 5 high findings
- 10 medium findings
- 50 low findings
- 20 informational findings

Critical: `full_count = ceil(100/25) = 4`. `2 ≤ 4` → `penalty = 2 * 25 = 50`
High: `full_count = ceil(100/12) = 9`. `5 ≤ 9` → `penalty = 5 * 12 = 60`
Medium: `full_count = ceil(100/5) = 20`. `10 ≤ 20` → `penalty = 10 * 5 = 50`
Low: `full_count = ceil(100/2) = 50`. `50 ≤ 50` → `penalty = 50 * 2 = 100`
Informational: `full_count = ceil(100/1) = 100`. `20 ≤ 100` → `penalty = 20 * 1 = 20`

Total deduction = `50 + 60 + 50 + 100 + 20 = 280` → clamped to 100 →
**score = 0**.

A more typical project with:

- 0 critical, 2 high, 5 medium, 10 low, 20 informational

`penalty = 0 + 24 + 25 + 20 + 20 = 89` → **score = 11**.

A clean project with 0 findings → **score = 100**.

## Risk bands

| Score range | Risk level |
|-------------|------------|
| 80–100      | Low        |
| 60–79       | Moderate   |
| 40–59       | Elevated   |
| 20–39       | High       |
| 0–19        | Critical   |

## Dismissed findings

Findings marked as **False Positive**, **Accepted Risk** or **Fixed** do
NOT count toward the deduction. The score is recomputed from the remaining
open findings.

## What the score is NOT

- It is NOT a measure of compliance with PCI-DSS, ISO 27001, SOC 2 or any
  other framework.
- It is NOT a substitute for penetration testing, threat modeling or
  dynamic analysis.
- It is NOT comparable across projects of different sizes or domains — a
  small library will naturally score higher than a large web application.
- It is NOT a guarantee that an application is secure even when the score
  is 100, because static analysis cannot detect every class of bug.

## Where to see it

- **Dashboard**: each scan row shows its score.
- **Vulnerability Results**: the score for the loaded scan is shown at the
  top of the page.
- **Scan Comparison**: shows baseline vs current score and the delta.
- **Reports**: PDF / HTML / JSON reports include the score and this
  methodology text.

---

## Risk priority (separate from the score)

The security score measures the whole project. The **risk-priority tier**
answers a different question: which finding should be fixed first?

| Tier | Meaning | Typical contents |
| --- | --- | --- |
| P1 | Act now | Critical/high findings in directly exploitable classes (SQLi, command injection, deserialization, …), exposed credentials, KEV-listed advisories |
| P2 | Fix this cycle | High/Medium findings in exploitable classes, high-severity advisories |
| P3 | Scheduled work | Medium findings, moderate advisories |
| P4 | Backlog | Low findings, weak-practice warnings |
| P5 | Informational | Style/informational notes |

The tier is computed from information DARKSCAN actually has: severity and
confidence of the finding, the CWE's exploitation class, credential
exposure, and — only when online enrichment ran and answered — CISA KEV
membership and EPSS probability. Where intelligence is missing (offline scan,
unreachable service, no fixed version) the finding lists the gap explicitly
instead of guessing.

**The risk-priority tier is NOT a CVSS score.** CVSS base scores are never
computed, estimated or fabricated by DARKSCAN; when a severity label comes
from an advisory, it is the advisory's own classification.
