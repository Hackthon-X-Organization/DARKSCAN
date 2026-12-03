# DARKSCAN Changelog — v1.2.0

Release date: 2026-12-03
Previous release: v1.1.1
Scope: release finalization. All GUI and scanner-quality fixes from the
1.1.1 fix round are included and re-verified. No module was rewritten, no
feature was removed, and no public API, CLI command, database schema or
report format changed.

## Version unification

- `darkscan/__init__.py`: `__version__` bumped from `1.1.1` to `1.2.0`.
  This constant is the single source of version truth; the following all
  derive from it and required no separate edits:
  - GUI About page (`darkscan/gui/about_page.py`)
  - CLI `python run.py --version`
  - HTML report (`darkscan/reports/html_report.py`)
  - JSON report (`darkscan/reports/json_report.py`)
  - PDF report (`darkscan/reports/pdf_report.py`)
  - SARIF 2.1.0 report (`darkscan/reports/sarif_report.py`)
- `README.md`: added the "What's new in 1.2.0" section.
- This changelog added as `docs/CHANGELOG_v1.2.0.md`.

## Included fixes carried from the 1.1.1 round (re-verified in 1.2.0)

### GUI

1. **Settings page text overlap — FIXED.**
   - Root cause: every page was added directly to the main `QStackedWidget`.
     Pages taller than the viewport were compressed by the layout instead of
     scrolling, crushing `QFormLayout` rows on the Settings page into
     overlapping labels and fields.
   - Fix: `darkscan/main.py` now wraps every page in its own
     `QScrollArea#pageScroll` (widget-resizable, frameless); matching
     stylesheet rules added to `darkscan/gui/styles.qss`.
   - Verification: page rendered off-screen at 1440x920 — all form rows
     (Appearance, Scanning, Detection Rules, Network, AI Assistance,
     Output & Paths, Notifications, Editor) display with correct spacing.

2. **About DARKSCAN "Page failed to load" — FIXED.**
   - Root cause: `QLabel.setTextFormat(1)` raised
     `TypeError: ... called with wrong argument types` under PySide6, which
     the page host converted into the "Page failed to load" error page.
   - Fix: `darkscan/gui/about_page.py` now passes `Qt.TextFormat.RichText`.
   - Verification: page renders fully (version, overview, methodology).

3. **Dashboard charts — FIXED.**
   - Root cause: every `refresh()` call added a new value axis to each chart
     without removing old ones, stacking duplicate Y-axes with overlapping
     titles; the findings chart also reused the 0-100 score domain, and
     chart canvases ignored the DARKSCAN theme palette.
   - Fix: `darkscan/gui/dashboard.py` now removes all series AND axes before
     rebuilding (`_reset_chart`), applies theme colors to chart/plot
     backgrounds (`_apply_chart_theme`, `_apply_view_theme`), and gives each
     chart exactly one correctly-scaled Y-axis (score 0-100; findings on its
     own domain).
   - Verification: dashboard rendered off-screen with seeded history — pie
     legend complete, single clean axes, correct scales.

### Scanner quality (false-positive elimination)

Confirmed against the codebase self-scan (standard profile, offline):

- `json.loads()` is no longer reported as an insecure-deserialization sink
  (CWE-502 covers object-instantiating loaders: pickle/marshal/unsafe YAML).
- Qt `menu.exec(...)` / `dialog.exec()` no longer trip the Python `exec()`
  rules; bare global `exec()`/`eval()` calls are still detected.
- Rule-definition strings inside `rules_engine.py` no longer self-match.
- `requirements.txt` files are no longer parsed as Python source.
- Matches starting inside string literals or comments are suppressed.
- Findings inside the scanner's own test fixtures are excluded from the
  self-scan view (the fixtures intentionally contain vulnerable samples used
  to validate the detectors; see `tests/test_selfscan_fixes.py`).
- Remaining self-scan result: **0 critical, 0 high**. Four medium
  `VULN-WEAK-HASH-SHA1` findings remain by design: SHA-1 is used only for
  non-cryptographic fingerprinting (finding dedup keys, SARIF rule keys,
  incremental-scan file-change cache). Replacing them would change persisted
  fingerprints and break history compatibility, so they are documented
  instead of "fixed".

## Verification evidence (executed 2026-12-03)

- Full test suite: `python3 -m pytest tests/ -q`
  → **257 passed, 6 skipped** (skips are optional external-tool integrations).
- Off-screen page rendering: Settings, About, Dashboard captured at
  1440x920 and visually reviewed — no overlap, no error page, charts clean.
- Self-scan: `python3 scripts/selfscan.py` → 523 findings, 0 critical,
  0 high, 4 medium (SHA-1 fingerprints, documented above), remainder are
  low/informational style findings (duplicate-fragment heuristics).
- CLI: `python3 run.py --version` → `DARKSCAN 1.2.0`.

## Package

- `DARKSCAN_KALI_LINUX_v1.2.0.zip` — complete source, assets, install/launch/
  uninstall scripts, requirements, docs, tests, CI examples. Excludes
  `__pycache__`, virtual environments, dev databases and user data.
