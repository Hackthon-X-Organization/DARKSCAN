"""Dependency vulnerability analysis.

Parses common dependency manifests, extracts package names + versions, and
looks them up against a bundled local advisory database. When
``settings.enable_internet_checks`` is True, an OSV-based lookup is also
attempted via :mod:`darkscan.integrations.osv`.

The local database is intentionally minimal: it flags well-known, widely
publicized vulnerable package versions (e.g. old log4j, old django, old
lodash). It is NOT a substitute for the real OSV/NVD feeds, and the UI makes
that clear. Every finding records its ``source`` field so the user knows
whether the data is local or fetched from OSV.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable, List, Optional, Tuple

# tomllib is stdlib from Python 3.11; fall back to tomli on 3.10 (mirrors the
# polyfill documented in requirements.txt — the unconditional stdlib import
# broke Python 3.10 installs).
try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - py3.10 path
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

from darkscan.config import DEPENDENCY_MANIFESTS, Settings
from darkscan.models import Confidence, DependencyFinding, Severity
from darkscan.utils.helpers import read_text_safely
from darkscan.utils.logger import get_logger

log = get_logger()

# Optional per-file progress hook: on_file(path, status) with status in
# {"ok", "skipped", "failed"}. Passed by the scan pipeline.
FileHook = Optional[Callable[[Path, str], None]]


# ---------------------------------------------------------------------------
# Bundled local advisory snippets (curated, NOT a complete database).
# Each entry: (package_lower, vulnerable_range_predicate, severity, cve, fix_hint)
# ---------------------------------------------------------------------------

def _vulnerable_ranges() -> List[Tuple[str, str, callable, Severity, str, str]]:
    """Return a curated list of known-bad version ranges.

    Predicates are simple functions operating on a parsed (major, minor, patch)
    tuple. We avoid importing packaging.Version to keep the dependency
    surface small.
    """
    def lt(maj, min_, pat):
        return lambda v: v < (maj, min_, pat)
    def ge(maj, min_, pat):
        return lambda v: v >= (maj, min_, pat)
    def between(lo, hi):
        return lambda v: lo <= v < hi

    return [
        # log4j — CVE-2021-44228 (Log4Shell)
        ("log4j-core", ">=2.0.0,<2.15.0", between((2,0,0),(2,15,0)), Severity.CRITICAL, "CVE-2021-44228", "Upgrade to log4j-core 2.17.1+"),
        ("log4j", ">=2.0.0,<2.15.0", between((2,0,0),(2,15,0)), Severity.CRITICAL, "CVE-2021-44228", "Upgrade to log4j 2.17.1+"),
        # Django SQL injection / XSS etc.
        ("django", "<3.2.0", lt(3,2,0), Severity.HIGH, "CVE-2021-33203", "Upgrade to Django 3.2+ (LTS) or 4.2+"),
        ("django", ">=3.2.0,<3.2.13", between((3,2,0),(3,2,13)), Severity.HIGH, "CVE-2022-28346", "Upgrade to Django 3.2.13+"),
        # requests — CVE-2023-32681 (proxy auth header leak)
        ("requests", "<2.31.0", lt(2,31,0), Severity.MEDIUM, "CVE-2023-32681", "Upgrade to requests 2.31.0+"),
        # PyYAML — CVE-2020-14343 (yaml.load arbitrary code)
        ("pyyaml", "<5.4", lt(5,4,0), Severity.HIGH, "CVE-2020-14343", "Upgrade to PyYAML 5.4+"),
        # lodash — CVE-2021-23337 command injection
        ("lodash", "<4.17.21", lt(4,17,21), Severity.HIGH, "CVE-2021-23337", "Upgrade to lodash 4.17.21+"),
        # minimist — prototype pollution
        ("minimist", "<1.2.6", lt(1,2,6), Severity.MEDIUM, "CVE-2021-44906", "Upgrade to minimist 1.2.6+"),
        # axios — SSRF CVE-2024-39338
        ("axios", "<1.7.4", lt(1,7,4), Severity.MEDIUM, "CVE-2024-39338", "Upgrade to axios 1.7.4+"),
        # Pillow — multiple buffer overflows
        ("pillow", "<9.0.1", lt(9,0,1), Severity.HIGH, "CVE-2022-22817", "Upgrade to Pillow 9.0.1+"),
        # Flask — CVE-2023-30861 (cookie disclosure)
        ("flask", "<2.2.5", lt(2,2,5), Severity.MEDIUM, "CVE-2023-30861", "Upgrade to Flask 2.2.5+"),
        # cryptography — CVE-2023-49083 use-after-free
        ("cryptography", "<41.0.6", lt(41,0,6), Severity.HIGH, "CVE-2023-49083", "Upgrade to cryptography 41.0.6+"),
        # jinja2 — CVE-2024-22195 XSS
        ("jinja2", "<3.1.3", lt(3,1,3), Severity.MEDIUM, "CVE-2024-22195", "Upgrade to Jinja2 3.1.3+"),
        # urllib3 — CVE-2023-45803 (cookie leak)
        ("urllib3", "<1.26.18", lt(1,26,18), Severity.MEDIUM, "CVE-2023-45803", "Upgrade to urllib3 1.26.18+ or 2.0.7+"),
    ]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def analyze(files: List[Path], root: Path, settings: Settings, online: bool = False,
            on_file: FileHook = None) -> List[DependencyFinding]:
    findings: List[DependencyFinding] = []

    # Identify manifest files among the discovered files.
    manifests: List[Path] = []
    for path in files:
        if path.name in DEPENDENCY_MANIFESTS:
            manifests.append(path)

    # Walk root again because lockfiles may have been excluded by extension filter.
    if not manifests:
        for path in root.rglob("*"):
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            if path.name in DEPENDENCY_MANIFESTS:
                manifests.append(path)

    manifests = sorted(set(manifests))

    packages: List[Tuple[str, str, Path, str]] = []  # (name, version, manifest, source)
    for m in manifests:
        try:
            extracted = _extract_packages(m)
        except Exception as exc:  # one malformed manifest must not kill the scan
            log.warning("dependency_scanner: failed to parse %s: %s", m, exc)
            if on_file:
                on_file(m, "failed")
            continue
        packages.extend(extracted)
        if on_file:
            on_file(m, "ok" if extracted else "skipped")

    # Local advisory lookup
    ranges = _vulnerable_ranges()
    for name, version, manifest, source in packages:
        parsed = _parse_version(version)
        if parsed is None:
            findings.append(DependencyFinding(
                title=f"Unpinned dependency: {name}",
                description=f"Package '{name}' in {manifest.name} has no version pin.",
                file_path=str(_rel(manifest, root)),
                line_number=0,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                scanner="dependency_scanner",
                category="dependency",
                cwe="CWE-1104",
                remediation="Pin to a specific, reviewed version.",
                technical_explanation="Unpinned dependencies make builds non-reproducible and audit difficult.",
                package=name,
                installed_version=version or "(unpinned)",
                source=source,
            ))
            continue
        for pkg, range_str, predicate, sev, cve, fix in ranges:
            if pkg != name.lower():
                continue
            try:
                if predicate(parsed):
                    findings.append(DependencyFinding(
                        title=f"Vulnerable dependency: {name} {version}",
                        description=f"Package '{name}' version {version} matches the vulnerable range {range_str}.",
                        file_path=str(_rel(manifest, root)),
                        line_number=0,
                        severity=sev,
                        confidence=Confidence.HIGH,
                        scanner="dependency_scanner",
                        category="dependency",
                        cwe="CWE-1104",
                        cve=cve,
                        remediation=fix,
                        technical_explanation=f"Advisory: {cve}. Vulnerable range: {range_str}.",
                        references=[f"https://nvd.nist.gov/vuln/detail/{cve}"],
                        package=name,
                        installed_version=version,
                        vulnerable_range=range_str,
                        fixed_version=fix.split()[-1] if fix else "",
                        source=f"darkscan-local-advisory ({source})",
                    ))
            except Exception:
                continue

    # Optional online OSV check
    if online:
        try:
            from darkscan.integrations import osv as integ_osv
            online_findings = integ_osv.lookup_packages(packages, root=root)
            findings.extend(online_findings)
        except Exception as exc:
            log.warning("OSV online lookup failed: %s", exc)
        # Optional exploitability enrichment (CISA KEV / EPSS). Degrades
        # silently to "unknown" when offline or the service is unreachable.
        try:
            from darkscan.integrations import enrichment
            enrichment.enrich_dependency_findings(findings)
        except Exception as exc:
            log.warning("exploitability enrichment failed: %s", exc)

    return findings


# ---------------------------------------------------------------------------
# Manifest parsers
# ---------------------------------------------------------------------------


def _extract_packages(manifest: Path) -> List[Tuple[str, str, Path, str]]:
    name = manifest.name
    if name in ("requirements.txt", "requirements-dev.txt"):
        return _parse_requirements(manifest)
    if name == "pyproject.toml":
        return _parse_pyproject(manifest)
    if name in ("Pipfile", "Pipfile.lock"):
        return _parse_toml_generic(manifest)
    if name == "poetry.lock":
        return _parse_poetry_lock(manifest)
    if name in ("package.json",):
        return _parse_package_json(manifest)
    if name in ("package-lock.json",):
        return _parse_package_lock(manifest)
    if name in ("yarn.lock",):
        return _parse_yarn_lock(manifest)
    if name in ("composer.json",):
        return _parse_composer(manifest)
    if name in ("Gemfile.lock",):
        return _parse_gemfile_lock(manifest)
    if name in ("Cargo.toml",):
        return _parse_cargo(manifest)
    if name in ("go.mod",):
        return _parse_gomod(manifest)
    return []


def _parse_requirements(path: Path) -> List[Tuple[str, str, Path, str]]:
    text = read_text_safely(path) or ""
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # strip environment markers
        line = line.split(";")[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*([=<>!~]=?)?\s*([A-Za-z0-9_.\-]+)?", line)
        if not m:
            continue
        name = m.group(1)
        ver = m.group(3) or ""
        out.append((name, ver, path, "requirements.txt"))
    return out


def _parse_pyproject(path: Path) -> List[Tuple[str, str, Path, str]]:
    if tomllib is None:
        return []
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except Exception:
        return []
    out: List[Tuple[str, str, Path, str]] = []
    poetry = data.get("tool", {}).get("poetry", {})
    for section in ("dependencies", "dev-dependencies"):
        deps = poetry.get(section) or {}
        for name, val in deps.items():
            ver = val if isinstance(val, str) else ""
            out.append((name, ver, path, "pyproject.toml"))
    # PEP 621 project.dependencies
    project = data.get("project", {})
    for entry in project.get("dependencies", []) or []:
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*([=<>!~]=?)?\s*([A-Za-z0-9_.\-]+)?", entry)
        if m:
            out.append((m.group(1), m.group(3) or "", path, "pyproject.toml"))
    return out


def _parse_toml_generic(path: Path) -> List[Tuple[str, str, Path, str]]:
    if tomllib is None:
        return []
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except Exception:
        return []
    out: List[Tuple[str, str, Path, str]] = []
    packages = data.get("packages") or data.get("default") or {}
    if isinstance(packages, dict):
        for name, val in packages.items():
            ver = val if isinstance(val, str) else ""
            out.append((name, ver, path, path.name))
    return out


def _parse_poetry_lock(path: Path) -> List[Tuple[str, str, Path, str]]:
    """poetry.lock stores packages as [[package]] arrays of tables."""
    if tomllib is None:
        return []
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except Exception:
        return []
    out: List[Tuple[str, str, Path, str]] = []
    for pkg in data.get("package", []) or []:
        if isinstance(pkg, dict) and pkg.get("name"):
            out.append((str(pkg["name"]), str(pkg.get("version", "")), path, "poetry.lock"))
    return out


def _parse_yarn_lock(path: Path) -> List[Tuple[str, str, Path, str]]:
    """Yarn classic lockfile v1 blocks look like:
        "@babel/code-frame@^7.0.0":
          version "7.22.13"
    """
    text = read_text_safely(path) or ""
    out: List[Tuple[str, str, Path, str]] = []
    current_name = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith('"') and line.endswith('":'):
            first_spec = line.strip('"').rstrip(":").split(",")[0]
            current_name = first_spec.rsplit("@", 1)[0]
        elif line.startswith("version") and current_name:
            ver = line.split(None, 1)[1].strip('"') if len(line.split(None, 1)) > 1 else ""
            if current_name and ver:
                out.append((current_name, ver, path, "yarn.lock"))
            current_name = ""
    return out


def _parse_package_json(path: Path) -> List[Tuple[str, str, Path, str]]:
    text = read_text_safely(path) or ""
    try:
        data = json.loads(text)
    except Exception:
        return []
    out = []
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, ver in (data.get(section) or {}).items():
            out.append((name, _strip_caret(ver), path, "package.json"))
    return out


def _parse_package_lock(path: Path) -> List[Tuple[str, str, Path, str]]:
    text = read_text_safely(path) or ""
    try:
        data = json.loads(text)
    except Exception:
        return []
    out = []
    packages = data.get("packages") or {}
    for key, info in packages.items():
        if not key:
            continue
        name = key.split("node_modules/")[-1]
        ver = info.get("version", "")
        out.append((name, _strip_caret(ver), path, "package-lock.json"))
    return out


def _parse_composer(path: Path) -> List[Tuple[str, str, Path, str]]:
    text = read_text_safely(path) or ""
    try:
        data = json.loads(text)
    except Exception:
        return []
    out = []
    for section in ("require", "require-dev"):
        for name, ver in (data.get(section) or {}).items():
            out.append((name, ver, path, "composer.json"))
    return out


def _parse_gemfile_lock(path: Path) -> List[Tuple[str, str, Path, str]]:
    text = read_text_safely(path) or ""
    out = []
    for m in re.finditer(r"^\s{4}([A-Za-z0-9_\-]+)\s+\(([^)]+)\)", text, re.MULTILINE):
        out.append((m.group(1), m.group(2), path, "Gemfile.lock"))
    return out


def _parse_cargo(path: Path) -> List[Tuple[str, str, Path, str]]:
    if tomllib is None:
        return []
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except Exception:
        return []
    out = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps = data.get(section) or {}
        for name, val in deps.items():
            if isinstance(val, str):
                out.append((name, val, path, "Cargo.toml"))
            elif isinstance(val, dict) and "version" in val:
                out.append((name, val["version"], path, "Cargo.toml"))
    return out


def _parse_gomod(path: Path) -> List[Tuple[str, str, Path, str]]:
    text = read_text_safely(path) or ""
    out = []
    for m in re.finditer(r"^\s*(?:require\s+)?([A-Za-z0-9_./\-]+)\s+v([0-9.]+)", text, re.MULTILINE):
        out.append((m.group(1), m.group(2), path, "go.mod"))
    return out


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_version(s: str) -> Optional[Tuple[int, int, int]]:
    if not s:
        return None
    s = re.sub(r"[^0-9.].*$", "", s.strip().lstrip("v^~>=<"))
    parts = s.split(".")
    try:
        nums = [int(p) for p in parts if p.isdigit()]
    except ValueError:
        return None
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:3])  # type: ignore


def _strip_caret(ver: str) -> str:
    if not ver:
        return ""
    return ver.lstrip("^~>=< ")


def _rel(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        return path
