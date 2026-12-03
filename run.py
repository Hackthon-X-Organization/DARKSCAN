#!/usr/bin/env python3
"""DARKSCAN application launcher.

Usage::

    python run.py            # launch the GUI
    python run.py --version  # print version and exit
    python run.py --cli PATH # run a headless scan (no GUI) and exit

CI/CD additions (all optional; existing arguments are unchanged)::

    python run.py --cli PATH --fail-on high      # security gate -> exit 3
    python run.py --cli PATH --report-dir out/   # JSON + SARIF reports
    python run.py --cli PATH --sbom cyclonedx    # SBOM export (also: spdx)

Exit codes (CLI mode):

  0  scan completed, gate not tripped (or no gate configured)
  1  invalid arguments / target path does not exist
  2  GUI failed to start (GUI mode only)
  3  security gate tripped: findings at or above --fail-on severity exist
  4  scan failed (pipeline error, timeout or cancellation)

This is the entry point that the ``darkscan`` terminal command and the
desktop entry point call. It must work from any CWD because the install
script symlinks it into ``/usr/local/bin``.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Make sure the darkscan package is importable when run from source.
sys.path.insert(0, str(Path(__file__).resolve().parent))

# Severity ranks used by the --fail-on security gate.
_SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="darkscan",
        description="DARKSCAN — Application Security Intelligence Platform",
    )
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    parser.add_argument("--cli", metavar="PATH", help="Run a headless scan on PATH and exit (no GUI)")
    parser.add_argument("--profile", default="standard", choices=("quick", "standard", "deep"))
    parser.add_argument("--report-dir", default=None, help="Directory to write JSON/SARIF reports to (CLI mode)")
    parser.add_argument(
        "--fail-on", default="none",
        choices=("none", "informational", "low", "medium", "high", "critical"),
        help="Security gate for CI: exit with code 3 when a finding at this severity or higher is OPEN",
    )
    parser.add_argument(
        "--sbom", default=None, choices=("cyclonedx", "spdx"),
        help="Also export a software bill of materials (CycloneDX 1.5 or SPDX 2.3)",
    )
    args = parser.parse_args()

    from darkscan import __version__
    if args.version:
        print(f"DARKSCAN {__version__}")
        return 0

    if args.cli:
        return _run_cli(args)

    # GUI mode
    try:
        from darkscan.main import run_app
    except Exception as exc:
        print(f"ERROR: cannot start GUI: {exc}", file=sys.stderr)
        return 2
    return run_app()


def _run_cli(args) -> int:
    from darkscan.config import Settings, ensure_user_dirs
    from darkscan.database import Database
    from darkscan.reports import json_report, sarif_report
    from darkscan.utils.workers import run_scan_pipeline

    ensure_user_dirs()
    settings = Settings()
    db = Database(settings.db_path)

    project = Path(args.cli).expanduser().resolve()
    if not project.exists():
        print(f"ERROR: path does not exist: {project}", file=sys.stderr)
        return 1

    def progress(p):
        sys.stdout.write(f"\r{p.phase:20s} {p.percent:5.1f}%  {p.message[:60]}")
        sys.stdout.flush()

    print(f"DARKSCAN — scanning {project} ({args.profile} profile)")
    try:
        result = run_scan_pipeline(str(project), settings, args.profile, progress=progress, db=db)
    except Exception as exc:
        print(f"\nERROR: scan failed: {getattr(exc, 'message', exc)}", file=sys.stderr)
        return 4
    print()  # newline after progress bar
    rec = result.record
    print(f"Scan complete: {rec.project_name}")
    print(f"  Files discovered: {rec.files_discovered}")
    print(f"  Files analyzed:   {rec.files_analyzed}")
    if rec.files_skipped or rec.files_failed:
        print(f"  Files skipped:    {rec.files_skipped}")
        print(f"  Files failed:     {rec.files_failed}")
    print("  Findings:")
    print(f"    Critical: {rec.findings_critical}")
    print(f"    High:     {rec.findings_high}")
    print(f"    Medium:   {rec.findings_medium}")
    print(f"    Low:      {rec.findings_low}")
    print(f"    Info:     {rec.findings_informational}")
    print(f"  Security score: {rec.security_score}/100 ({rec.risk_level})")
    print(f"  Scan ID: {rec.scan_id}")

    failed_engines = {k: v for k, v in result.scanner_statuses.items() if "error" in v}
    if failed_engines:
        print("  Engine status (failures do not abort the scan):")
        for name, status in sorted(failed_engines.items()):
            print(f"    {name}: {status}")

    if args.report_dir:
        out = Path(args.report_dir).expanduser()
        out.mkdir(parents=True, exist_ok=True)
        base = f"darkscan_{rec.project_name}_{rec.scan_id[:8]}"
        json_path = out / f"{base}.json"
        sarif_path = out / f"{base}.sarif"
        statuses = result.scanner_statuses
        json_report.write(json_report.generate(rec, result.findings, statuses), json_path)
        sarif_report.write(sarif_report.generate(rec, result.findings), sarif_path)
        print("  Reports written:")
        print(f"    {json_path}")
        print(f"    {sarif_path}")

        if args.sbom:
            from darkscan.reports import sbom as sbom_report
            packages = sbom_report.extract_packages_from_root(project)
            doc = (sbom_report.generate_cyclonedx(packages, project)
                   if args.sbom == "cyclonedx"
                   else sbom_report.generate_spdx(packages, project))
            sbom_path = out / f"{base}.sbom.{'cdx.json' if args.sbom == 'cyclonedx' else 'spdx.json'}"
            sbom_report.write(doc, sbom_path)
            print(f"    {sbom_path}  ({len(doc.get('components', doc.get('packages', [])))} components)")

    # --- Security gate (CI/CD) -------------------------------------------
    gate = args.fail_on
    if gate and gate != "none":
        threshold = _SEVERITY_ORDER.index(gate)
        tripping = [
            f for f in result.findings
            if f.status.value == "open" and _SEVERITY_ORDER.index(f.severity.value) >= threshold
        ]
        if tripping:
            top = max(tripping, key=lambda f: _SEVERITY_ORDER.index(f.severity.value))
            print(
                f"\nSECURITY GATE FAILED (--fail-on {gate}): {len(tripping)} open finding(s) at or "
                f"above {gate}. Highest: {top.title} ({top.severity.value}) at {top.file_path}:{top.line_number}",
                file=sys.stderr,
            )
            return 3
        print(f"\nSecurity gate passed (--fail-on {gate}): no open findings at or above {gate}.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
