"""Tests for SBOM generation (CycloneDX 1.5 / SPDX 2.3) — fully offline."""

from __future__ import annotations

import json
from pathlib import Path

from darkscan.reports import sbom


def _packages(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text("django==2.2.0\nrequests==2.20.0\n")
    return sbom.extract_packages_from_root(tmp_path)


def test_extract_packages_offline(tmp_path):
    packages = _packages(tmp_path)
    names = {p[0].lower() for p in packages}
    assert "django" in names
    assert "requests" in names


def test_cyclonedx_structure(tmp_path):
    packages = _packages(tmp_path)
    doc = sbom.generate_cyclonedx(packages, tmp_path)
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.5"
    assert doc["serialNumber"].startswith("urn:uuid:")
    names = {c["name"].lower() for c in doc["components"]}
    assert {"django", "requests"} <= names
    # Must be JSON-serializable
    json.dumps(doc)


def test_spdx_structure(tmp_path):
    packages = _packages(tmp_path)
    doc = sbom.generate_spdx(packages, tmp_path)
    assert doc["spdxVersion"] == "SPDX-2.3"
    assert doc["dataLicense"] == "CC0-1.0"
    names = {p["name"].lower() for p in doc["packages"]}
    assert {"django", "requests"} <= names
    json.dumps(doc)


def test_deduplication(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\nflask==2.0.0\n")
    packages = sbom.extract_packages_from_root(tmp_path)
    doc = sbom.generate_cyclonedx(packages, tmp_path)
    flask_components = [c for c in doc["components"] if c["name"].lower() == "flask"]
    assert len(flask_components) == 1


def test_write(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n")
    packages = sbom.extract_packages_from_root(tmp_path)
    doc = sbom.generate_cyclonedx(packages, tmp_path)
    out = tmp_path / "out" / "sbom.json"
    sbom.write(doc, out)
    assert out.exists() and out.stat().st_size > 50
