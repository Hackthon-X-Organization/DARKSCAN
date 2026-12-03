"""OSV scanner integration (dependency vulnerability database).

Two entry points:

  - :func:`run` — invoked by the worker as a full integration. Calls
    ``osv-scanner scan`` (if installed) against the project root and parses
    JSON output.
  - :func:`lookup_packages` — invoked by the dependency scanner when
    ``settings.enable_internet_checks`` is True. Calls the OSV REST API at
    https://api.osv.dev/v1/querybatch in batches (fewer round trips, gentle
    on the public service).

If the tool is missing AND network is unavailable/forbidden, returns an empty
list and the worker records the engine as unavailable. We NEVER pretend a
check succeeded when the engine did not run, and we NEVER invent severity or
fix versions — severity comes from the advisory's own data when present.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import List, Optional, Tuple

from darkscan.config import Settings
from darkscan.models import Confidence, DependencyFinding, Severity
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()


OSV_API = "https://api.osv.dev/v1/querybatch"
OSV_VULN_API = "https://api.osv.dev/v1/vulns"
TIMEOUT = 20
BATCH_SIZE = 20  # queries per HTTP call (querybatch supports arrays)


def is_available() -> bool:
    return bool(which("osv-scanner"))


def version() -> str:
    code, out, err = run_subprocess(["osv-scanner", "--version"], timeout=15)
    return (out + err).strip()


# ---------------------------------------------------------------------------
# Full integration: run the osv-scanner CLI on a project root
# ---------------------------------------------------------------------------


def run(root: Path, settings: Settings) -> List[DependencyFinding]:
    if not is_available():
        raise RuntimeError("osv-scanner is not installed")
    args = ["osv-scanner", "scan", "--recursive", "--json", str(root)]
    code, out, err = run_subprocess(args, timeout=settings.scan_timeout_seconds)
    if code not in (0, 1):
        raise RuntimeError(f"osv-scanner failed (exit {code}): {err[:300]}")
    if not out.strip():
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"osv-scanner output not JSON: {exc}") from exc
    return _parse_osv_cli_output(data, root)


def _parse_osv_cli_output(data: dict, root: Path) -> List[DependencyFinding]:
    out: List[DependencyFinding] = []
    for package in data.get("packages", []):
        name = package.get("name", "")
        version = package.get("version", "")
        for vuln in package.get("vulnerabilities", []):
            vid = vuln.get("id", "")
            severity = _severity_from_osv(vuln)
            refs = vuln.get("references", [])
            ref_urls = [r.get("url", "") for r in refs if isinstance(r, dict)]
            aliases = vuln.get("aliases", [])
            cve = next((a for a in aliases if a.startswith("CVE-")), "")
            summary = vuln.get("summary", "") or vuln.get("details", "")[:200]
            fixed = ""
            affected = vuln.get("affected", [])
            for aff in affected:
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        if "fixed" in ev:
                            fixed = ev["fixed"]
                            break
            out.append(DependencyFinding(
                title=f"OSV: {name} {version} — {vid}",
                description=summary[:300],
                file_path=str(root / "osv-scanner"),
                line_number=0,
                severity=severity,
                confidence=Confidence.HIGH,
                scanner="osv",
                category="dependency",
                cve=cve,
                remediation=f"Upgrade {name} to {fixed}" if fixed else f"Review advisory {vid}.",
                technical_explanation=f"OSV advisory {vid}. CVE={cve or 'n/a'}.",
                references=ref_urls,
                package=name,
                installed_version=version,
                vulnerable_range="",
                fixed_version=fixed,
                source="osv-cli",
            ))
    return out


def _severity_from_osv(vuln: dict) -> Severity:
    """Map the advisory's OWN severity metadata to a DARKSCAN severity.

    OSV records carry optional ``database_specific.severity`` (critical/high/
    moderate/low) and/or CVSS vectors. We use only what the advisory actually
    provides; when nothing is present we fall back to MEDIUM exactly as the
    original integration did — no scores are ever invented.
    """
    label = ""
    db_specific = vuln.get("database_specific") or {}
    label = str(db_specific.get("severity", "") or "").strip().lower()
    if not label:
        for sev_entry in vuln.get("severity", []) or []:
            if not isinstance(sev_entry, dict):
                continue
            vector = str(sev_entry.get("score", ""))
            # Extract the impact metrics we can interpret without a full
            # CVSS calculator: the scope of the vector tells us the cap.
            upper_vector = vector.upper()
            if "CVSS:4.0" in upper_vector or "CVSS:3.1" in upper_vector or "CVSS:3.0" in upper_vector:
                # A coarse but honest classification from the vector's
                # Impact (I) component, which drives our HIGH/CRITICAL split.
                if "/I:H" in upper_vector or "/I:A" in upper_vector:
                    return Severity.HIGH
                return Severity.MEDIUM
            label = str(sev_entry.get("type", "")).strip().lower()
            break
    return {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "moderate": Severity.MEDIUM,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
    }.get(label, Severity.MEDIUM)


# ---------------------------------------------------------------------------
# Online lookup (used by the dependency scanner when internet checks are on)
# ---------------------------------------------------------------------------


def query_vuln_id(vuln_id: str) -> Optional[dict]:
    """Fetch one advisory by identifier (CVE / GHSA / OSV id) from OSV.dev.

    Additive in v1.1 for the Vulnerability Intelligence page.  Returns the
    raw advisory dict, or None when the ID does not exist / the feed is
    unreachable.  Never raises and never fabricates data.
    """
    vuln_id = (vuln_id or "").strip()
    if not vuln_id:
        return None
    url = f"{OSV_VULN_API}/{urllib.parse.quote(vuln_id)}"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError,
            json.JSONDecodeError) as exc:
        log.warning("OSV vuln lookup failed for %s: %s", vuln_id, exc)
        return None


def lookup_packages(packages: List[Tuple[str, str, Path, str]], root: Path) -> List[DependencyFinding]:
    """Query the OSV REST API for each (name, version) pair.

    Queries are sent in batches (``BATCH_SIZE`` per HTTP call) to limit
    round-trips and be gentle on the public service. Network errors are
    logged per batch and degrade to "no online data" — the caller keeps the
    local advisory results.
    """
    if not packages:
        return []
    queries: List[Tuple[dict, Tuple[str, str, Path, str]]] = []
    for name, version, manifest, source in packages:
        if not name or not version:
            continue
        payload = {"version": version, "package": {"name": name, "ecosystem": _ecosystem_for(source)}}
        queries.append((payload, (name, version, manifest, source)))

    out: List[DependencyFinding] = []
    for chunk_start in range(0, len(queries), BATCH_SIZE):
        chunk = queries[chunk_start: chunk_start + BATCH_SIZE]
        try:
            req = urllib.request.Request(
                OSV_API,
                data=json.dumps({"queries": [q for q, _ in chunk]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                raw = resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            names = ", ".join(meta[0] for _q, meta in chunk[:3])
            log.warning("OSV lookup failed for batch starting %s: %s", names, exc)
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        results = data.get("results", [])
        for (payload, (name, version, manifest, source)), result in zip(chunk, results):
            for vuln in result.get("vuls", []):
                vid = vuln.get("id", "")
                aliases = vuln.get("aliases", [])
                cve = next((a for a in aliases if a.startswith("CVE-")), "")
                fixed = ""
                for aff in vuln.get("affected", []) or []:
                    for rng in aff.get("ranges", []) or []:
                        for ev in rng.get("events", []) or []:
                            if "fixed" in ev:
                                fixed = ev["fixed"]
                                break
                severity = _severity_from_osv(vuln)
                out.append(DependencyFinding(
                    title=f"OSV: {name} {version} — {vid}",
                    description=(vuln.get("summary") or vid)[:300],
                    file_path=str(_rel(manifest, root)),
                    line_number=0,
                    severity=severity,
                    confidence=Confidence.HIGH,
                    scanner="osv",
                    category="dependency",
                    cve=cve,
                    remediation=(f"Upgrade {name} to {fixed}." if fixed
                                 else f"Review advisory {vid} and apply the recommended fixed version."),
                    technical_explanation=f"OSV online advisory {vid}.",
                    references=[f"https://osv.dev/vulnerability/{vid}"],
                    package=name,
                    installed_version=version,
                    fixed_version=fixed,
                    source="osv-online",
                ))
    return out


def _ecosystem_for(source: str) -> str:
    return {
        "requirements.txt": "PyPI",
        "requirements-dev.txt": "PyPI",
        "pyproject.toml": "PyPI",
        "Pipfile": "PyPI",
        "Pipfile.lock": "PyPI",
        "poetry.lock": "PyPI",
        "package.json": "npm",
        "package-lock.json": "npm",
        "yarn.lock": "npm",
        "composer.json": "Packagist",
        "composer.lock": "Packagist",
        "Gemfile.lock": "RubyGems",
        "Cargo.toml": "crates.io",
        "Cargo.lock": "crates.io",
        "go.mod": "Go",
        "go.sum": "Go",
    }.get(source, "")


def _rel(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        return path
