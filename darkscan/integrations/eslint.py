"""ESLint integration (JavaScript / TypeScript linter).

We require a project-local ESLint setup. DARKSCAN will NOT install ESLint or
write a configuration file. If no eslint binary is found on PATH, the
integration returns an empty result and the worker marks it unavailable.

The integration uses ``--format json`` and applies a security-focused rule
set (``--rule`` flags) only when no local config is present.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, Severity
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()


def is_available() -> bool:
    return bool(which("eslint"))


def version() -> str:
    code, out, err = run_subprocess(["eslint", "--version"], timeout=15)
    return (out + err).strip()


def run(root: Path, settings: Settings) -> List[Finding]:
    if not is_available():
        raise RuntimeError("eslint is not installed")
    # Look for JS/TS files; ESLint needs them passed explicitly when no config exists.
    js_files: List[str] = []
    for ext in ("*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs"):
        for p in root.rglob(ext):
            try:
                if "node_modules" in p.parts:
                    continue
                if not p.is_file():
                    continue
            except OSError:
                continue
            js_files.append(str(p))
            if len(js_files) >= 500:
                break
        if len(js_files) >= 500:
            break
    if not js_files:
        return []

    args = ["eslint", "--format", "json", "--no-eslintrc",
            "--rule", '{"no-eval":"error","no-implied-eval":"error",'
                     '"no-new-func":"error","no-script-url":"error",'
                     '"no-extend-native":"warn"}',
            "--parser-options", "ecmaVersion:2020,sourceType:module",
            *js_files]
    code, out, err = run_subprocess(args, timeout=settings.scan_timeout_seconds)
    if code not in (0, 1, 2):
        raise RuntimeError(f"eslint failed (exit {code}): {err[:300]}")
    if not out.strip():
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"eslint output not JSON: {exc}") from exc

    findings: List[Finding] = []
    sev_map = {1: Severity.LOW, 2: Severity.HIGH}
    for file_entry in data:
        file_path = file_entry.get("filePath", "")
        try:
            file_path = str(Path(file_path).relative_to(root))
        except (ValueError, TypeError):
            pass
        for msg in file_entry.get("messages", []):
            sev = sev_map.get(msg.get("severity", 1), Severity.LOW)
            rule = msg.get("ruleId", "") or "(no-rule)"
            findings.append(Finding(
                title=f"ESLint: {rule}",
                description=msg.get("message", ""),
                file_path=file_path,
                line_number=int(msg.get("line", 0) or 0),
                severity=sev,
                confidence=Confidence.HIGH,
                scanner="eslint",
                category="bug" if rule.startswith("no-") else "bug",
                remediation=f"Fix ESLint rule '{rule}'.",
                technical_explanation=msg.get("message", ""),
                language="javascript",
            ))
    return findings
