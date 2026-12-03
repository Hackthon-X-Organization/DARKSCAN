"""Optional exploitability enrichment for dependency advisories.

When ``settings.enable_internet_checks`` is True and the dependency scanner
runs online, this module enriches advisory findings with:

  - CISA Known Exploited Vulnerabilities (KEV) membership  -> known_exploited
  - FIRST EPSS exploitation probability                    -> epss_score

Hard rules
----------
- NEVER fabricates values. A finding keeps ``known_exploited="unknown"`` and
  an empty ``epss_score`` unless a live source actually answered.
- Fully offline-safe: every fetch failure degrades to "unknown" + a log line,
  never an exception that could break a scan.
- Responses are cached under ``~/.local/share/darkscan/cache`` for
  ``CACHE_TTL_HOURS`` hours to be gentle on the public data sources.
- Request timeouts are strict; both endpoints are simple GETs.

Data sources (public, no API key required):
  - https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  - https://api.first.org/data/v1/epss?cve=CVE-XXXX-YYYY
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

from darkscan.config import USER_DATA_DIR
from darkscan.models import DependencyFinding
from darkscan.utils.logger import get_logger

log = get_logger()

KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"
HTTP_TIMEOUT = 15
CACHE_TTL_HOURS = 24
CACHE_DIR = Path(USER_DATA_DIR) / "cache"


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------


def _cache_path(name: str) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    return CACHE_DIR / name


def _load_cache(name: str) -> Optional[dict]:
    path = _cache_path(name)
    try:
        if not path.exists():
            return None
        age_hours = (time.time() - path.stat().st_mtime) / 3600.0
        if age_hours > CACHE_TTL_HOURS:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _store_cache(name: str, data: dict) -> None:
    try:
        _cache_path(name).write_text(json.dumps(data), encoding="utf-8")
    except Exception:
        pass  # cache is best-effort


def fetch_kev_set(force: bool = False) -> Dict[str, str]:
    """Return a mapping CVE -> date_added from the CISA KEV feed.

    Empty dict means "unavailable" — callers must treat that as unknown,
    never as "not exploited".
    """
    if not force:
        cached = _load_cache("cisa_kev.json")
        if cached is not None:
            return cached
    try:
        req = urllib.request.Request(KEV_FEED_URL, headers={"User-Agent": "DARKSCAN"})
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as exc:
        log.warning("KEV feed unavailable: %s", exc)
        return {}
    out: Dict[str, str] = {}
    for vuln in data.get("vulnerabilities", []) or []:
        cve = str(vuln.get("cveID", "")).strip().upper()
        if cve:
            out[cve] = str(vuln.get("dateAdded", ""))
    if out:
        _store_cache("cisa_kev.json", out)
    return out


# ---------------------------------------------------------------------------
# EPSS
# ---------------------------------------------------------------------------


def fetch_epss_scores(cves: List[str]) -> Dict[str, str]:
    """Return a mapping CVE -> EPSS probability string for the CVEs that the
    FIRST EPSS service actually returned. Missing CVEs are absent from the
    result (the caller keeps them as empty string = unavailable)."""
    wanted = sorted({c for c in cves if c and c.upper().startswith("CVE-")})
    if not wanted:
        return {}
    cached = _load_cache("epss_scores.json") or {}
    fresh: Dict[str, str] = {}
    missing = [c for c in wanted if c not in cached]
    if missing:
        # The EPSS API accepts up to 100 CVEs per call via repeated params.
        for chunk_start in range(0, len(missing), 50):
            chunk = missing[chunk_start: chunk_start + 50]
            url = EPSS_URL + "?" + "&".join(f"cve={c}" for c in chunk)
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "DARKSCAN"})
                with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError) as exc:
                log.warning("EPSS lookup unavailable: %s", exc)
                continue
            for row in data.get("data", []) or []:
                cve = str(row.get("cve", "")).strip().upper()
                score = str(row.get("epss", "")).strip()
                if cve and score:
                    fresh[cve] = score
        if fresh:
            merged = dict(cached)
            merged.update(fresh)
            _store_cache("epss_scores.json", merged)
    out: Dict[str, str] = {}
    for cve in wanted:
        if cve in fresh:
            out[cve] = fresh[cve]
        elif cve in cached:
            out[cve] = cached[cve]
    return out


# ---------------------------------------------------------------------------
# Finding enrichment
# ---------------------------------------------------------------------------


def enrich_dependency_findings(findings: List[DependencyFinding]) -> None:
    """Populate ``known_exploited`` / ``epss_score`` on dependency findings in
    place, using only real data. Offline or failed lookups leave the fields
    untouched ("unknown" / "")."""
    cves = [f.cve for f in findings if f.cve]
    if not cves:
        return
    kev = fetch_kev_set()
    epss = fetch_epss_scores(cves)
    for f in findings:
        if not f.cve:
            continue
        if f.cve.upper() in kev:
            f.known_exploited = "yes"
        elif kev:  # feed answered but CVE not listed
            f.known_exploited = "no"
        score = epss.get(f.cve.upper())
        if score:
            f.epss_score = score
