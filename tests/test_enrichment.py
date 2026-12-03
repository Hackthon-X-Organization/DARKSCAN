"""Tests for the OSV integration improvements (batching, honest severity)
and the optional KEV/EPSS enrichment (mocked transports, offline-safe)."""

from __future__ import annotations

import json
from pathlib import Path

from darkscan.integrations import enrichment
from darkscan.integrations import osv as osv_module
from darkscan.models import DependencyFinding, Severity


# ---------------------------------------------------------------------------
# OSV severity mapping (uses ONLY advisory-provided data)
# ---------------------------------------------------------------------------


def test_severity_from_database_specific():
    assert osv_module._severity_from_osv({"database_specific": {"severity": "CRITICAL"}}) == Severity.CRITICAL
    assert osv_module._severity_from_osv({"database_specific": {"severity": "high"}}) == Severity.HIGH
    assert osv_module._severity_from_osv({"database_specific": {"severity": "moderate"}}) == Severity.MEDIUM
    assert osv_module._severity_from_osv({"database_specific": {"severity": "low"}}) == Severity.LOW


def test_severity_defaults_to_medium_when_unknown():
    assert osv_module._severity_from_osv({}) == Severity.MEDIUM
    assert osv_module._severity_from_osv({"database_specific": {}}) == Severity.MEDIUM


def test_lookup_packages_batches_requests(monkeypatch):
    """Multiple packages go out as ONE batched HTTP call; a clean result slot
    yields no finding; advisory severity/fix data is honored."""
    calls = []

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"results": [
                {"vuls": [{"id": "GHSA-test-1", "aliases": ["CVE-2025-0001"],
                           "database_specific": {"severity": "high"},
                           "affected": [{"ranges": [{"events": [{"fixed": "2.31.0"}]}]}]}]},
                {},  # second package clean
            ]}).encode()

    def fake_urlopen(req, timeout=None):
        calls.append(json.loads(req.data.decode()))
        return FakeResp()

    monkeypatch.setattr(osv_module.urllib.request, "urlopen", fake_urlopen)

    packages = [("requests", "2.20.0", Path("requirements.txt"), "requirements.txt"),
                ("clean-pkg", "1.0.0", Path("requirements.txt"), "requirements.txt")]
    findings = osv_module.lookup_packages(packages, Path("/tmp"))
    assert len(calls) == 1  # one batched call instead of two
    assert len(calls[0]["queries"]) == 2
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].fixed_version == "2.31.0"
    assert findings[0].cve == "CVE-2025-0001"
    assert findings[0].package == "requests"


def test_lookup_packages_network_failure_degrades(monkeypatch):
    import urllib.error

    def fake_urlopen(req, timeout=None):
        raise urllib.error.URLError("network down")

    monkeypatch.setattr(osv_module.urllib.request, "urlopen", fake_urlopen)
    packages = [("requests", "2.20.0", Path("requirements.txt"), "requirements.txt")]
    assert osv_module.lookup_packages(packages, Path("/tmp")) == []


# ---------------------------------------------------------------------------
# KEV / EPSS enrichment (mocked HTTP, offline-first semantics)
# ---------------------------------------------------------------------------


def test_enrichment_sets_kev_yes(monkeypatch, tmp_path):
    monkeypatch.setattr(enrichment, "fetch_kev_set", lambda force=False: {"CVE-2021-44228": "2021-12-10"})
    monkeypatch.setattr(enrichment, "fetch_epss_scores", lambda cves: {"CVE-2021-44228": "0.9712"})

    dep = DependencyFinding(
        title="OSV: log4j", description="d", file_path="pom.xml",
        severity=Severity.CRITICAL, cwe="CWE-1104", cve="CVE-2021-44228",
        package="log4j-core", installed_version="2.0",
    )
    enrichment.enrich_dependency_findings([dep])
    assert dep.known_exploited == "yes"
    assert dep.epss_score == "0.9712"


def test_enrichment_kev_no_when_feed_answered(monkeypatch):
    monkeypatch.setattr(enrichment, "fetch_kev_set", lambda force=False: {"CVE-2020-0001": "2020-01-01"})
    monkeypatch.setattr(enrichment, "fetch_epss_scores", lambda cves: {})

    dep = DependencyFinding(
        title="OSV: pkg", description="d", file_path="x",
        severity=Severity.LOW, cwe="CWE-1104", cve="CVE-2021-9999",
        package="pkg", installed_version="1.0",
    )
    enrichment.enrich_dependency_findings([dep])
    assert dep.known_exploited == "no"   # feed answered, CVE not listed
    assert dep.epss_score == ""          # EPSS unavailable stays empty


def test_enrichment_offline_leaves_unknown(monkeypatch):
    monkeypatch.setattr(enrichment, "fetch_kev_set", lambda force=False: {})
    monkeypatch.setattr(enrichment, "fetch_epss_scores", lambda cves: {})

    dep = DependencyFinding(
        title="OSV: pkg", description="d", file_path="x",
        severity=Severity.LOW, cwe="CWE-1104", cve="CVE-2021-9999",
        package="pkg", installed_version="1.0",
    )
    enrichment.enrich_dependency_findings([dep])
    assert dep.known_exploited == "unknown"
    assert dep.epss_score == ""


def test_epss_parsing_from_mocked_response(monkeypatch):
    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"data": [{"cve": "CVE-2023-32681", "epss": "0.4521"}]}).encode()

    monkeypatch.setattr(enrichment.urllib.request, "urlopen", lambda req, timeout=None: FakeResp())
    monkeypatch.setattr(enrichment, "_load_cache", lambda name: None)
    stored = {}
    monkeypatch.setattr(enrichment, "_store_cache", lambda name, data: stored.update({name: data}))

    scores = enrichment.fetch_epss_scores(["CVE-2023-32681"])
    assert scores.get("CVE-2023-32681") == "0.4521"
