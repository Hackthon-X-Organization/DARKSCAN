# DARKSCAN Changelog — v1.2.2

Release date: 2026-12-03
Previous release: v1.2.1
Scope: one persistence bug fix (dependency/secret finding subclass
restoration) plus honest empty-state messages for the Dependency Security
and Vulnerability Intelligence pages. No module was rewritten, no feature
was removed, no schema or API change.

## Reported symptoms

- "Vulnerability Intelligence shows: Select a scan with dependency findings
  first."
- "Dependency scan is not working."

## Root causes (verified against the source, reproduced before fixing)

1. **Reload dropped the finding subclass** (`darkscan/database.py::
   get_findings`). Findings are persisted as full JSON dicts including all
   subclass fields, but on load every row was rebuilt as the base `Finding`
   class. Reloaded dependency findings therefore lost `package`,
   `installed_version`, `vulnerable_range`, `fixed_version`, `source`,
   `known_exploited`, `epss_score`, `reachable` and
   `reachability_evidence`; reloaded secret findings lost `masked_value`
   and `secret_type`. Any scan whose dependency findings *did* exist showed
   up in the GUI with empty Package/Installed/Fixed columns and
   "KEV: unknown", looking broken.
2. **Misleading guard message**: clicking "Analyze reachability" on a scan
   without dependency findings showed "Select a scan with dependency
   findings first" — confusing because a scan *was* selected; the actual
   situation is that the scan contains no dependency-category findings.
3. **Legitimate clean result perceived as failure**: a scan of an
   up-to-date project (e.g. DARKSCAN itself — PySide6 / reportlab /
   Jinja2 / tomli have no vulnerable versions in the advisory data) yields
   0 dependency findings by design. The Dependency Security page used to
   display a bare "0 dependency findings" with no explanation.

## Fixes

1. `get_findings()` now restores the persisted subclass per row
   (`dependency` → `DependencyFinding`, `secret` → `SecretFinding`,
   otherwise base `Finding`) via `from_dict`, which filters unknown keys —
   fully backward compatible: older rows lacking subclass fields load with
   dataclass defaults.
2. The Vulnerability Intelligence dialog now explains that the selected
   scan has 0 dependency findings, what the dependency engine reports, and
   what kind of project produces CVE-level results.
3. The Dependency Security page summary now distinguishes a clean result
   ("no package in this scan's manifests matched a known-vulnerable
   version — normal for up-to-date projects") from the count display.

## Verification evidence (executed 2026-12-03)

- End-to-end pipeline on a fixture project with vulnerable pinned deps:
  6 dependency findings produced → persisted → reloaded as
  `DependencyFinding` with package=django/requests/pyyaml/flask/pillow/
  cryptography, installed + fixed versions, CVEs and source intact;
  secret findings reload as `SecretFinding` with masked values;
  plain findings unchanged.
- Off-screen GUI capture (1440x920) with the seeded scan: Vulnerability
  Intelligence shows the full CVE table with severity colors and
  reachability ("reachable ✓ (imported …)" / "not imported"); Dependency
  Security shows all columns populated. "Analyze reachability" runs without
  the guard dialog when findings exist.
- Clean-scan check: Dependency Security summary displays the explanatory
  empty-state text.
- Full test suite (GUI tests enabled):
  `QT_QPA_PLATFORM=offscreen python3 -m pytest tests/ -q`
  → **275 passed, 0 failed** (includes new regression test
  `tests/test_database.py::test_get_findings_restores_subclasses` covering
  the subclass round-trip and legacy-row defaults).

## Package

- `DARKSCAN_KALI_LINUX_v1.2.2.zip` — complete source, assets, install/
  launch/uninstall scripts, requirements, docs, tests, CI examples.
  Excludes `__pycache__`, virtual environments, dev databases and user data.
