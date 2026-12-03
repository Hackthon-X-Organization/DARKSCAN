"""SBOM generation (CycloneDX 1.5 and SPDX 2.3, JSON only).

Builds a Software Bill of Materials from the package list the dependency
scanner extracts from local manifests (requirements.txt, pyproject.toml,
package-lock.json, poetry.lock, yarn.lock, go.mod, Cargo.toml, ...). The SBOM
is fully offline — no advisory lookups happen here.

CycloneDX: https://cyclonedx.org/schema/bom-1.5.schema.json
SPDX:      https://spdx.github.io/spdx-spec/v2.3/
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

DARKSCAN_TOOL_VERSION = "1.1.0"


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _manifest_key(packages: List[Tuple[str, str, Path, str]]) -> List[Tuple[str, str, str]]:
    """De-duplicate (name, version) pairs and remember one source manifest."""
    seen: Dict[Tuple[str, str], str] = {}
    for name, version, _manifest, _source in packages:
        key = (name.lower(), version or "unpinned")
        if key not in seen:
            seen[key] = _manifest.name if _manifest else ""
    return [(n, v, m) for (n, v), m in seen.items()]


def generate_cyclonedx(packages: List[Tuple[str, str, Path, str]], root: Path) -> Dict:
    """Return a CycloneDX 1.5 JSON document as a dict."""
    components = []
    for name, version, manifest in _manifest_key(packages):
        components.append({
            "type": "library",
            "bom-ref": f"pkg:{name}@{version}",
            "name": name,
            "version": version or "(unpinned)",
            "purl": _purl(name, version),
        })
    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _iso_now(),
            "component": {
                "type": "application",
                "name": root.name or "project",
            },
            "tools": [{"vendor": "DARKSCAN", "name": "DARKSCAN", "version": DARKSCAN_TOOL_VERSION}],
            "properties": [
                {"name": "darkscan:offline", "value": "true"},
                {"name": "darkscan:componentCount", "value": str(len(components))},
            ],
        },
        "components": components,
    }


def generate_spdx(packages: List[Tuple[str, str, Path, str]], root: Path) -> Dict:
    """Return an SPDX 2.3 JSON document as a dict."""
    doc_uuid = uuid.uuid4()
    items = []
    for idx, (name, version, manifest) in enumerate(_manifest_key(packages), start=1):
        items.append({
            "SPDXID": f"SPDXRef-Package-{idx}",
            "name": name,
            "versionInfo": version or "(unpinned)",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "supplier": "NOASSERTION",
        })
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"SBOM-{root.name or 'project'}",
        "documentNamespace": f"https://darkscan.local/sbom/{doc_uuid}",
        "creationInfo": {
            "created": _iso_now(),
            "creators": [f"Tool: DARKSCAN-{DARKSCAN_TOOL_VERSION}"],
            "licenseListVersion": "3.21",
        },
        "packages": items,
    }


def _purl(name: str, version: str) -> str:
    return f"pkg:generic/{name}@{version}" if version else f"pkg:generic/{name}"


def write(document: Dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(document, fh, indent=2)
    return path


def extract_packages_from_root(root: Path) -> List[Tuple[str, str, Path, str]]:
    """Extract (name, version, manifest, source) tuples from the manifests
    under ``root`` without running any advisory lookup (offline, fast)."""
    from darkscan.config import DEPENDENCY_MANIFESTS
    from darkscan.scanner.dependency_scanner import _extract_packages

    packages: List[Tuple[str, str, Path, str]] = []
    manifests: List[Path] = []
    try:
        for path in root.rglob("*"):
            try:
                if path.is_file() and path.name in DEPENDENCY_MANIFESTS:
                    manifests.append(path)
            except OSError:
                continue
    except Exception:
        return packages
    for manifest in sorted(set(manifests)):
        try:
            packages.extend(_extract_packages(manifest))
        except Exception:
            continue
    return packages
