"""Dependency reachability analysis (additive in v1.1).

Distinguishes vulnerable packages that are actually IMPORTED/REQUIRED by
the scanned code from packages that are declared but never referenced.
Reachability is determined by scanning the discovered source files for
import/require statements of the package name — an honest, deterministic
signal (not a full call-graph analysis; a package can be reachable via a
code path this check cannot see).

Results are stored on the finding as ``reachable`` ("yes" / "no" /
"unknown") plus a short ``reachability_evidence`` string.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List

from darkscan.utils.helpers import get_file_language, read_text_safely
from darkscan.utils.logger import get_logger

log = get_logger()

_IMPORT_RES: Dict[str, List[re.Pattern[str]]] = {
    "python": [
        re.compile(r"^\s*import\s+([\w\.]+)", re.MULTILINE),
        re.compile(r"^\s*from\s+([\w\.]+)\s+import", re.MULTILINE),
    ],
    "javascript": [
        re.compile(r"""(?:^|\s)require\s*\(\s*['"]([\w@/\.\-]+)['"]\s*\)""", re.MULTILINE),
        re.compile(r"""(?:^|\s)import\s+(?:[\w{}\s,]+\s+from\s+)?['"]([\w@/\.\-]+)['"]""", re.MULTILINE),
    ],
    "typescript": [
        re.compile(r"""(?:^|\s)require\s*\(\s*['"]([\w@/\.\-]+)['"]\s*\)""", re.MULTILINE),
        re.compile(r"""(?:^|\s)import\s+(?:type\s+)?(?:[\w{}\s,]+\s+from\s+)?['"]([\w@/\.\-]+)['"]""", re.MULTILINE),
    ],
    "go": [
        re.compile(r"\"([\w\.\-/]+)\"", re.MULTILINE),
    ],
    "java": [
        re.compile(r"^\s*import\s+(?:static\s+)?([\w\.]+)\s*;", re.MULTILINE),
    ],
    "php": [
        re.compile(r"^\s*use\s+([\w\\]+)", re.MULTILINE),
    ],
    "ruby": [
        re.compile(r"^\s*require(?:_relative)?\s+[\"']([\w/]+)[\"']", re.MULTILINE),
    ],
}

_ANALYZED_ENGINES = {"dependency_scanner", "osv"}


def _package_import_names(package: str) -> List[str]:
    """Candidate identifiers used when importing the package."""
    names = {package.lower()}
    base = package.split("/")[0].lower() if "/" in package else package.lower()
    names.add(base)
    # Python: django-hyphen packages import as django_hyphen or short name
    py_name = base.replace("-", "_")
    names.add(py_name)
    # scoped npm: @scope/pkg -> require('@scope/pkg') already covered by base
    return sorted(n for n in names if n)


def _normalize_module(name: str) -> str:
    name = name.lower().strip("'\"")
    if name.startswith("./") or name.startswith("../"):
        return ""
    # Java/PHP style separators
    name = name.replace("\\", "/").rstrip("/")
    return name


def scan_imports(files: List[Path], settings=None) -> Dict[str, List[dict]]:
    """Collect which packages/modules are imported per language.

    Returns {language: [{module, file, line}, …]} — capped to keep memory
    bounded on large repositories.
    """
    found: Dict[str, List[dict]] = {}
    max_hits_per_file = 2000
    for path in files:
        lang = get_file_language(path)
        patterns = _IMPORT_RES.get(lang)
        if not patterns:
            continue
        text = read_text_safely(path, max_bytes=2_000_000)
        if text is None:
            continue
        hits = found.setdefault(lang, [])
        try:
            for pattern in patterns:
                for m in pattern.finditer(text):
                    mod = _normalize_module(m.group(1))
                    if not mod:
                        continue
                    line_no = text[: m.start()].count("\n") + 1
                    hits.append({"module": mod, "file": str(path), "line": line_no})
                    if len(hits) > max_hits_per_file:
                        break
        except Exception as exc:
            log.warning("import scan failed for %s: %s", path, exc)
    return found


def analyze_reachability(findings: List[Path], files: List[Path], settings=None) -> int:
    """Update DependencyFinding objects in-place with reachability.

    ``findings`` is the scan's finding list (dependency findings updated);
    returns the number of findings enriched.  Findings whose vulnerable
    package name does not appear in any import statement are marked
    reachable="no"; languages we cannot analyze reliably are left
    "unknown" — never guessed.
    """
    # Extract dependency findings dynamically (avoid import cycle cost).
    deps = []
    for f in findings:
        pkg = getattr(f, "package", "")
        if pkg and getattr(f, "category", "") == "dependency":
            deps.append(f)
    if not deps:
        return 0

    imports = scan_imports(files, settings)

    # Flatten module names per language for fast membership checks.
    modules_by_lang: Dict[str, set] = {
        lang: {h["module"] for h in hits} for lang, hits in imports.items()
    }
    evidence_by_lang: Dict[str, Dict[str, dict]] = {}
    for lang, hits in imports.items():
        by_mod = {}
        for h in hits:
            by_mod.setdefault(h["module"], h)
        evidence_by_lang[lang] = by_mod

    # Language candidates per package ecosystem: the scanner does not track
    # the manifest language on every finding, so we check all languages whose
    # import syntax we can read and only report "no" when NOTHING matched.
    enriched = 0
    for f in deps:
        candidates = _package_import_names(str(getattr(f, "package", "")))
        matched = None
        for lang, modules in modules_by_lang.items():
            for cand in candidates:
                # exact or module-prefix match (e.g. 'flask.app' imports flask)
                for mod in modules:
                    if mod == cand or mod.startswith(cand + ".") or \
                            mod.startswith(cand + "/") or mod.split("/")[0] == cand:
                        matched = evidence_by_lang[lang][mod]
                        break
                if matched:
                    break
            if matched:
                break
        if matched is not None:
            try:
                f.reachable = "yes"
                f.reachability_evidence = (
                    f"imported in {matched['file']}:{matched['line']}"
                )
            except Exception:
                pass
            enriched += 1
        else:
            # No import found in ANY analyzable language.  Only claim "no"
            # when at least one relevant language was actually scanned;
            # otherwise the honest answer is "unknown".
            if modules_by_lang:
                try:
                    f.reachable = "no"
                    f.reachability_evidence = (
                        "no import of this package found in the scanned source files"
                    )
                except Exception:
                    pass
                enriched += 1
            else:
                try:
                    f.reachable = "unknown"
                    f.reachability_evidence = (
                        "no importable source language found in this scan"
                    )
                except Exception:
                    pass
    return enriched
