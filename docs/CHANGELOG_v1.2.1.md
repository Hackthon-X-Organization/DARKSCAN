# DARKSCAN Changelog — v1.2.1

Release date: 2026-12-03
Previous release: v1.2.0
Scope: three targeted bug fixes (attack surface crash, UI lag, sidebar
reopen). No module was rewritten, no feature was removed, and no public API,
CLI command, database schema or report format changed.

## Fixed

### 1. Attack surface assessment crash (reported on hackthon.store)

- Symptom: `INFO Attack surface assessment started for hackthon.store` →
  `ERROR Attack surface assessment failed: not enough values to unpack
  (expected 2, got 1)`.
- Root cause: `tls_inspection()` in `darkscan/scanner/attack_surface.py`
  mis-unpacked the TLS certificate structure. `ssl.SSLSocket.getpeercert()`
  returns the subject as an RDNSequence (a tuple of RDNs, each RDN a tuple
  of `(key, value)` pairs), but the code iterated it as if it were a flat
  list of pairs and then re-unpacked a *string* key into two variables.
  The error was swallowed by the page worker's generic exception handler
  and surfaced as the "assessment failed" message. It only triggered when a
  real certificate was received (any live authorized domain), which is why
  offline tests did not catch it.
- Fix: the commonName extraction now iterates
  `for rdn in cert.get(... ) for k, v in rdn` — a 2-line change in the
  subject/issuer extraction.
- Regression tests (`tests/test_attack_surface.py`): `tls_inspection` is
  exercised against the real certificate data shape with socket/ssl mocked
  (no network); `assess_domain` completes end-to-end offline.

### 2. UI lag

Two independent hot paths were fixed:

- Scan progress flood (`darkscan/utils/workers.py`): the per-file progress
  hook emitted one queued cross-thread GUI signal **per analyzed file**.
  On a project with hundreds/thousands of files the main-thread event loop
  was flooded, freezing label updates and repainting. Progress signals are
  now throttled to ~10 Hz (and always emitted on the engine's final file),
  while cancellation/timeout checks still run between every file.
- Activity Log (`darkscan/gui/main.py`): the append-only log widget kept an
  unbounded undo/redo stack (every append and every manual trim created
  undo commands) and performed an O(n) Python-side block-selection trim on
  every append past 400 lines. It now disables undo/redo and lets
  `QTextDocument.maximumBlockCount` trim natively.

### 3. Sidebar cannot be reopened after collapsing

- Root cause: the Collapse button lives inside the sidebar's own layout,
  so hiding the sidebar hid the button with it — the sidebar could never
  be brought back (the button's "▶ Expand" text was unreachable).
- Fix: a slim "▶" rail button (`expand_rail_btn`) now lives OUTSIDE the
  sidebar in the middle layout, is hidden while the panel is shown, and
  appears at the left edge when collapsed; clicking it restores the panel.
  The in-panel Collapse button behavior is unchanged.
- Regression test: `tests/test_attack_surface.py::
  test_sidebar_reopen_after_collapse` toggles the sidebar offscreen and
  clicks the rail button to assert the panel returns.

## Verification evidence (executed 2026-12-03)

- Full test suite with GUI tests enabled:
  `QT_QPA_PLATFORM=offscreen python3 -m pytest tests/ -q`
  → **274 passed, 0 failed, 0 skipped**.
- Live-domain verification of the attack surface fix:
  `tls_inspection("hackthon.store")` → CN `hackthon.store`, expiry 43 days;
  `assess_domain("hackthon.store", authorized=True)` → 5 findings, full
  inventory (dns / tls / http / http_headers), no error.
- Collapse/reopen flow captured offscreen at 1440x920: collapsed state
  shows the rail, clicking it restores the panel.

## Package

- `DARKSCAN_KALI_LINUX_v1.2.1.zip` — complete source, assets, install/
  launch/uninstall scripts, requirements, docs, tests, CI examples.
  Excludes `__pycache__`, virtual environments, dev databases and user data.
