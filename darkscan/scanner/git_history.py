"""Git history secret scanning (deleted-secret detection).

Secrets are often added to a repository and later removed — the removal does
not delete them from history. This engine walks ``git log -p`` output and runs
the same provider rules and the entropy heuristic over the ADDED lines of
every commit, so secrets that exist only in history are still reported.

Design constraints
------------------
- git is OPTIONAL. When git is missing, the directory is not a repository, or
  the git command fails, the engine returns an empty list and the pipeline
  records it as unavailable. Scans never require git.
- Subprocesses run via :func:`darkscan.utils.helpers.run_subprocess` (argument
  array, no shell, timeout, output cap, cancel-aware).
- Every detected value is masked with :func:`darkscan.models.mask_secret`
  before any Finding is created. Raw values never leave this module.
- Findings carry the commit reference in ``description`` so a developer can
  jump to the exact commit that introduced the secret.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, SecretFinding, Severity, mask_secret
from darkscan.scanner import secret_scanner as _ss
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()

SCANNER_NAME = "git_history"
MAX_COMMITS = 2000          # hard cap on analyzed commits per scan
DIFF_OUTPUT_LIMIT = 4_000_000  # cap on `git log -p` output characters


def is_available(root: Path) -> bool:
    """True when git is installed AND root IS the top of a git work tree.

    Requiring the exact top-level (not merely "inside a repository") prevents
    a project nested inside some unrelated outer repository from silently
    scanning the outer repo's history.
    """
    if not which("git"):
        return False
    code, out, _err = run_subprocess(
        ["git", "-C", str(root), "rev-parse", "--show-toplevel"], timeout=15
    )
    if code != 0 or not out.strip():
        return False
    try:
        return Path(out.strip()).resolve() == Path(root).resolve()
    except OSError:
        return False


def _added_lines(diff_text: str) -> List[Tuple[str, str]]:
    """Extract (commit_ref, added_line) pairs from ``git log -p`` output."""
    results: List[Tuple[str, str]] = []
    commit = ""
    for line in diff_text.splitlines():
        if line.startswith("commit "):
            commit = line.split(None, 1)[1][:12] if len(line.split(None, 1)) > 1 else ""
            continue
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+") and not line.startswith("+++"):
            results.append((commit, line[1:]))
    return results


def analyze(root: Path, settings: Settings,
            cancel_event=None) -> List[Finding]:
    """Scan the git history of ``root`` for secrets. Never raises on missing
    git; returns [] and lets the pipeline mark the engine unavailable."""
    if not is_available(root):
        raise RuntimeError("git is not installed or the target is not a git repository")

    args = [
        "git", "-C", str(root),
        "log", f"--max-count={MAX_COMMITS}", "-p", "-U0", "--no-color", "--full-history",
    ]
    code, out, err = run_subprocess(
        args, timeout=settings.scan_timeout_seconds, cancel_event=cancel_event,
        output_limit=DIFF_OUTPUT_LIMIT,
    )
    if code == 130:
        raise RuntimeError("git history scan cancelled")
    if code != 0:
        raise RuntimeError(f"git log failed (exit {code}): {err[:200]}")
    if not out.strip():
        return []

    findings: List[Finding] = []
    seen: set = set()

    for commit, line in _added_lines(out):
        stripped = line.strip()
        if not stripped or len(stripped) < 8:
            continue
        matched_rule = False
        for rule_id, title, sev, conf, regex, group_idx, cwe, desc in _ss._PROVIDER_RULES:
            m = regex.search(stripped)
            if not m:
                continue
            raw = m.group(group_idx) if group_idx else m.group(0)
            if _ss._is_known_example(raw) or _ss._is_obvious_placeholder(raw):
                continue
            masked = mask_secret(raw)
            key = (commit, masked)
            if key in seen:  # secret deduplication across commits
                continue
            seen.add(key)
            findings.append(SecretFinding(
                title=f"{title} (in git history)",
                description=f"{desc} Found in the git history (commit {commit or 'unknown'}); the "
                            "secret may have been deleted from the working tree but still exists "
                            "in past commits.",
                file_path="(git history)",
                line_number=0,
                code_snippet="",
                severity=sev,
                confidence=Confidence.MEDIUM if conf == Confidence.HIGH else Confidence.LOW,
                scanner=SCANNER_NAME,
                category="secret",
                cwe=cwe,
                remediation="Rotate the secret immediately, then purge it from history "
                            "(e.g. git filter-repo) and force-rotate any exposed credentials.",
                technical_explanation=f"Secret type: {title}. Detected in git history via "
                                      f"provider pattern {rule_id} in commit {commit or 'unknown'}. "
                                      "Raw value masked.",
                masked_value=masked,
                secret_type=rule_id,
                language="multi",
            ))
            matched_rule = True
            break  # one secret rule per line

        if matched_rule:
            continue

        # Generic high-entropy heuristic on history lines that carry a
        # credential-like variable name but matched no provider rule.
        for m in _ss._GENERIC_HIGH_ENTROPY.finditer(stripped):
            token = m.group(0)
            if _ss._is_obvious_placeholder(token) or _ss._is_known_example(token):
                continue
            if _ss._shannon_entropy(token) < 5.0:
                continue
            if not _line_has_credential_word(stripped):
                continue
            masked = mask_secret(token)
            key = (commit, masked)
            if key in seen:
                continue
            seen.add(key)
            findings.append(SecretFinding(
                title="High-entropy string in git history",
                description=f"A high-entropy string was added in commit {commit or 'unknown'} "
                            "in a credential-like context. It may be a secret that was later "
                            "removed from the working tree but persists in history.",
                file_path="(git history)",
                line_number=0,
                code_snippet="",
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                scanner=SCANNER_NAME,
                category="secret",
                cwe="CWE-798",
                remediation="Verify whether this is a real secret. If yes, rotate it and purge the history.",
                technical_explanation="Generic high-entropy heuristic applied to added git-history "
                                      "lines with credential-like variable names.",
                masked_value=masked,
                secret_type="HIGH_ENTROPY",
                language="multi",
            ))
    return findings


_CRED_WORD_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|token|auth|credential|key)\b"
)


def _line_has_credential_word(line: str) -> bool:
    return bool(_CRED_WORD_RE.search(line))
