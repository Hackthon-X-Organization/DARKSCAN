"""Modular security rules engine (additive in v1.1).

Provides:
  - A registry of BUILT-IN detection rules (bug detection + vulnerability
    detection regex engines) that can be listed and disabled per application
    settings (``settings.disabled_rule_ids``).
  - USER-DEFINED custom regex rules persisted in the user data directory
    (``custom_rules.json``).  Custom rules are treated as UNTRUSTED input:
    they are validated (structure, severity, language, pattern length and
    compilability) before being saved or executed.
  - Semgrep rule-pack import: rules using ``pattern-regex`` are converted to
    validated custom rules; packs that need full Semgrep semantics are kept
    for the (optional) Semgrep binary integration instead of being faked.

The file also exposes an integrity hash so the GUI can display whether the
custom rule store changed externally.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from darkscan.config import USER_DATA_DIR
from darkscan.models import Finding
from darkscan.scanner.owasp_mapper import categorize
from darkscan.utils.logger import get_logger

log = get_logger()

SCANNER_NAME = "custom_rules"

RULES_FILE = Path(USER_DATA_DIR) / "custom_rules.json"

FileHook = Optional[Callable[[Path, str], None]]

_SEVERITY_MAP = {
    "critical": "critical", "error": "high", "high": "high",
    "warning": "medium", "medium": "medium", "info": "low",
    "low": "low", "note": "informational", "informational": "informational",
}

_KNOWN_LANGUAGES = {
    "python", "javascript", "typescript", "java", "php", "go", "ruby",
    "rust", "shell", "yaml", "json", "dockerfile", "config", "any",
}

_MAX_PATTERN_LEN = 2000
_MAX_RULES = 500


# ---------------------------------------------------------------------------
# Built-in rule registry
# ---------------------------------------------------------------------------


def list_builtin_rules() -> List[Dict[str, str]]:
    """Enumerate built-in rules from the two regex engines."""
    from darkscan.scanner import bug_detection, vulnerability_detection

    rules: List[Dict[str, str]] = []
    for rule in bug_detection._RULES:
        rid, title, sev, _conf, _rx, lang, cwe, _desc, _fix = rule
        rules.append({
            "id": rid, "title": title, "engine": "bug_detection",
            "severity": sev.value if hasattr(sev, "value") else str(sev),
            "language": ",".join(lang) if isinstance(lang, (tuple, list, set)) else str(lang),
            "cwe": cwe or "",
        })
    for rule in vulnerability_detection._RULES:
        rid, title, sev, _conf, _rx, lang, cwe, _owasp, _desc, _fix = rule
        rules.append({
            "id": rid, "title": title, "engine": "vulnerability_detection",
            "severity": sev.value if hasattr(sev, "value") else str(sev),
            "language": ",".join(lang) if isinstance(lang, (tuple, list, set)) else str(lang),
            "cwe": cwe or "",
        })
    return rules


def builtin_rule_count() -> int:
    return len(list_builtin_rules())


# ---------------------------------------------------------------------------
# Custom rule store
# ---------------------------------------------------------------------------


def validate_rule(rule: dict) -> Tuple[bool, List[str]]:
    """Validate one custom rule definition. Returns (ok, errors)."""
    errors: List[str] = []
    rid = str(rule.get("id", "")).strip()
    if not re.match(r"^[A-Z][A-Z0-9_\-]{2,63}$", rid):
        errors.append("id must be 3-64 chars: letters, digits, underscore or dash, starting with a letter")
    if not str(rule.get("title", "")).strip():
        errors.append("title is required")
    sev = str(rule.get("severity", "")).lower()
    if sev not in _SEVERITY_MAP:
        errors.append(f"severity must be one of {sorted(set(_SEVERITY_MAP))}")
    lang = str(rule.get("language", "")).lower()
    if lang not in _KNOWN_LANGUAGES:
        errors.append(f"language must be one of {sorted(_KNOWN_LANGUAGES)}")
    pattern = str(rule.get("pattern", ""))
    if not pattern:
        errors.append("pattern (regular expression) is required")
    elif len(pattern) > _MAX_PATTERN_LEN:
        errors.append(f"pattern too long (max {_MAX_PATTERN_LEN} chars)")
    else:
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"pattern does not compile: {exc}")
    if str(rule.get("description", "")).strip() == "":
        errors.append("description is required")
    return (len(errors) == 0, errors)


def load_custom_rules() -> List[dict]:
    """Load custom rules from the user rule store (validated on read)."""
    if not RULES_FILE.exists():
        return []
    try:
        data = json.loads(RULES_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        log.warning("custom rules file unreadable: %s", exc)
        return []
    if not isinstance(data, list):
        return []
    rules = []
    for r in data:
        if isinstance(r, dict) and validate_rule(r)[0]:
            rules.append(r)
        else:
            log.warning("skipping invalid custom rule entry: %s", str(r)[:80])
    return rules


def save_custom_rules(rules: List[dict]) -> Tuple[bool, List[str]]:
    """Validate and persist the full custom rule set."""
    if len(rules) > _MAX_RULES:
        return False, [f"too many rules ({len(rules)}); max {_MAX_RULES}"]
    errors: List[str] = []
    seen = set()
    for r in rules:
        ok, errs = validate_rule(r)
        if not ok:
            errors.extend(f"rule {r.get('id','?')}: {e}" for e in errs)
        if r.get("id") in seen:
            errors.append(f"duplicate rule id: {r.get('id')}")
        seen.add(r.get("id"))
    if errors:
        return False, errors
    RULES_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = RULES_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(rules, indent=2), encoding="utf-8")
    tmp.replace(RULES_FILE)
    return True, []


def rules_file_hash() -> str:
    """SHA-256 integrity fingerprint of the custom rule store."""
    if not RULES_FILE.exists():
        return ""
    return hashlib.sha256(RULES_FILE.read_bytes()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Semgrep pack import (treated as untrusted input)
# ---------------------------------------------------------------------------


def import_semgrep_rules(path: str) -> Dict[str, object]:
    """Import a Semgrep YAML rule pack.

    - ``pattern-regex`` rules → converted to validated DARKSCAN custom rules.
    - Other pattern kinds (metavariable-based patterns, taint-mode) are NOT
      faked: they are counted and reported as requiring the Semgrep binary.
    """
    try:
        import yaml  # optional
    except ImportError:
        return {"imported": 0, "converted": 0, "skipped": 0,
                "errors": ["PyYAML is required to read Semgrep rule packs (pip install pyyaml)"]}
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        return {"imported": 0, "converted": 0, "skipped": 0, "errors": [f"unreadable pack: {exc}"]}
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        return {"imported": 0, "converted": 0, "skipped": 0,
                "errors": ["not a Semgrep rule pack (expected top-level 'rules' list)"]}

    existing = {r["id"] for r in load_custom_rules()}
    converted: List[dict] = []
    errors: List[str] = []
    skipped = 0
    total = 0
    for rule in data["rules"]:
        total += 1
        if not isinstance(rule, dict):
            skipped += 1
            continue
        rid = str(rule.get("id", "")).upper().replace(".", "-")
        meta = rule.get("metadata") or {}
        sev_raw = str(rule.get("severity", "WARNING"))
        sev = _SEVERITY_MAP.get(sev_raw.lower(), "medium")
        langs = rule.get("languages") or ["any"]
        lang = str(langs[0]).lower()
        if lang not in _KNOWN_LANGUAGES:
            lang = "any"
        cwe = ""
        cwes = meta.get("cwe") or []
        if isinstance(cwes, list) and cwes:
            m = re.search(r"CWE-\d+", str(cwes[0]))
            cwe = m.group(0) if m else ""
        pattern_obj = rule.get("pattern-regex")
        if isinstance(pattern_obj, str) and 0 < len(pattern_obj) <= _MAX_PATTERN_LEN:
            ok, errs = validate_rule({
                "id": rid, "title": str(rule.get("id", rid)),
                "description": str(rule.get("message", ""))[:400],
                "severity": sev, "language": lang, "cwe": cwe,
                "pattern": pattern_obj,
            })
            if ok and rid not in existing:
                converted.append({
                    "id": rid, "title": str(rule.get("id", rid)),
                    "description": str(rule.get("message", ""))[:400],
                    "severity": sev, "language": lang, "cwe": cwe,
                    "pattern": pattern_obj,
                    "source": "semgrep-import",
                })
                existing.add(rid)
            elif not ok:
                errors.extend(f"{rid}: {e}" for e in errs)
            else:
                skipped += 1
        else:
            skipped += 1  # needs real Semgrep semantics — never faked
    if converted:
        ok, save_errors = save_custom_rules(load_custom_rules() + converted)
        if not ok:
            errors.extend(save_errors)
            converted = []
    return {
        "imported": total, "converted": len(converted), "skipped": skipped,
        "errors": errors,
        "note": "Rules using Semgrep metavariable patterns require the "
                "optional Semgrep binary and are NOT converted.",
    }


# ---------------------------------------------------------------------------
# Custom rule execution (pipeline engine)
# ---------------------------------------------------------------------------

_FILE_EXT_LANGUAGE = {
    ".py": "python", ".pyi": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".php": "php", ".go": "go", ".rb": "ruby", ".rs": "rust",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json",
    ".env": "config", ".ini": "config", ".cfg": "config", ".conf": "config",
    ".toml": "config",
}


def _rule_matches_file(rule: dict, path: Path) -> bool:
    lang = rule.get("language", "any")
    if lang == "any":
        return True
    if path.name.lower().startswith("dockerfile") and lang == "dockerfile":
        return True
    ext = path.suffix.lower()
    return _FILE_EXT_LANGUAGE.get(ext) == lang


def run_custom_rules(
    files: List[Path],
    root: Path,
    settings=None,
    on_file: FileHook = None,
) -> List[Finding]:
    """Execute validated user rules over the discovered files."""
    rules = [r for r in load_custom_rules() if r.get("source") != "disabled"]
    if not rules:
        return []
    compiled: List[Tuple[dict, "re.Pattern[str]"]] = []
    for rule in rules:
        try:
            compiled.append((rule, re.compile(str(rule["pattern"]))))
        except re.error as exc:
            log.warning("custom rule %s does not compile: %s", rule.get("id"), exc)

    findings: List[Finding] = []
    for path in files:
        applicable = [(r, rx) for r, rx in compiled if _rule_matches_file(r, path)]
        if not applicable:
            if on_file:
                on_file(path, "skipped")
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            if on_file:
                on_file(path, "failed")
            continue
        if on_file:
            on_file(path, "ok")
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = str(path)
        for rule, rx in applicable:
            try:
                for m in rx.finditer(text):
                    line_no = text[: m.start()].count("\n") + 1
                    snippet_line = text.splitlines()[line_no - 1] if line_no <= text.count("\n") + 1 else ""
                    findings.append(Finding(
                        title=str(rule.get("title", rule.get("id", "Custom rule match"))),
                        description=str(rule.get("description", "Matched a user-defined security rule.")),
                        file_path=rel, line_number=line_no,
                        code_snippet=snippet_line[:400],
                        severity=rule.get("severity", "medium"),
                        confidence="medium",
                        scanner=SCANNER_NAME, category="security",
                        rule_id=str(rule.get("id", "CUSTOM")),
                        cwe=str(rule.get("cwe", "") or ""),
                        owasp=categorize("A06"),
                        remediation="Review the match against the custom rule "
                                    f"({rule.get('id')}) and fix the code or "
                                    "adjust the rule.",
                        language=rule.get("language", "any"),
                    ))
                    break  # one match per file per rule
            except re.error:
                continue
    return findings
