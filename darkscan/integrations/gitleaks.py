"""Gitleaks integration (secret scanner)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import List

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, SecretFinding, Severity, mask_secret
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()


def is_available() -> bool:
    return bool(which("gitleaks"))


def version() -> str:
    code, out, err = run_subprocess(["gitleaks", "version"], timeout=15)
    text = (out + err).strip()
    return text.splitlines()[0] if text else ""


def run(root: Path, settings: Settings) -> List[Finding]:
    if not is_available():
        raise RuntimeError("gitleaks is not installed")
    # Use a temp report file to capture JSON output.
    with tempfile.NamedTemporaryFile(mode="w+", suffix=".json", delete=False) as tmp:
        report_path = tmp.name

    args = [
        "gitleaks", "detect",
        "--source", str(root),
        "--report-format", "json",
        "--report-path", report_path,
        "--no-banner",
        "--no-git",  # scan files as-is, not git history
        "--verbose",
    ]
    code, out, err = run_subprocess(args, timeout=settings.scan_timeout_seconds)
    # Exit codes: 0 = no leaks, 1 = leaks found, anything else = error.
    if code not in (0, 1):
        raise RuntimeError(f"gitleaks failed (exit {code}): {err[:300]}")

    try:
        with open(report_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return []
    finally:
        try:
            Path(report_path).unlink(missing_ok=True)
        except Exception:
            pass

    # Honour a .gitleaksignore file at the scan root (the gitleaks ignore
    # convention). Entries are treated as UNTRUSTED input and are parsed
    # defensively; see _load_ignore_file.
    ignored = _load_ignore_file(root)

    findings: List[Finding] = []
    for res in data:
        secret = res.get("Secret", "") or res.get("secret", "")
        if "***" in secret:
            # Already-masked placeholder (documentation, test data or a
            # previous DARKSCAN report). Never a working credential.
            continue
        masked = mask_secret(secret)
        file_path = res.get("File", "") or res.get("file", "")
        try:
            file_path = str(Path(file_path).relative_to(root))
        except (ValueError, TypeError):
            pass
        line_no = int(res.get("StartLine", 0) or 0)
        rule_id = res.get("RuleID", "") or "unknown"
        if (file_path.replace("\\", "/"), line_no, rule_id) in ignored:
            continue
        findings.append(SecretFinding(
            title=f"Gitleaks: {rule_id}",
            description=f"Gitleaks detected a secret of type '{rule_id}'.",
            file_path=file_path,
            line_number=line_no,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            scanner="gitleaks",
            category="secret",
            cwe="CWE-798",
            masked_value=masked,
            secret_type=rule_id,
            remediation="Move the secret to a secrets manager, rotate it, and purge from git history if needed.",
            technical_explanation=f"Secret type: {rule_id}. Raw value masked as {masked}.",
            language="multi",
        ))
    return findings


def _load_ignore_file(root: Path) -> set:
    """Parse ``<root>/.gitleaksignore`` (treated as untrusted input).

    Each non-comment line has the gitleaks fingerprint form
    ``[commit:]<file>:<line>:<ruleID>``.  Only the (file, line, rule) triple
    is used; any leading commit part is ignored.  Malformed lines are
    skipped.  Returns a set of ``(file, line, rule_id)`` tuples with
    normalized forward-slash paths.
    """
    path = root / ".gitleaksignore"
    if not path.is_file():
        return set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    entries = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.rsplit(":", 2)
        if len(parts) != 3:
            continue
        prefix, line_part, rule_part = (p.strip() for p in parts)
        # Drop a leading commit hash when present ("commit:file").
        file_part = prefix.rsplit(":", 1)[-1] if ":" in prefix else prefix
        try:
            line_no = int(line_part)
        except ValueError:
            continue
        if not file_part or not rule_part or line_no < 0:
            continue
        entries.add((file_part.replace("\\", "/"), line_no, rule_part))
    return entries
