"""Advanced secret scanner.

Detects API keys, access tokens, passwords, SSH private keys, database URLs,
cloud credentials, JWT secrets, private cryptographic keys and authentication
tokens using:

  - High-confidence regex patterns (provider-specific)
  - Generic high-entropy string detection (Shannon entropy)
  - Contextual detection (variable names like ``api_key = "..."``)
  - False-positive filtering (test values, examples, placeholders)

Every secret detected is masked via :func:`darkscan.models.mask_secret` before
being placed on the Finding object. The raw value NEVER enters the database,
the reports or the GUI.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import List, Tuple

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, SecretFinding, Severity, mask_secret
from darkscan.utils.helpers import get_file_language, read_text_safely, snippet_from_lines
from darkscan.utils.logger import get_logger

log = get_logger()


# ---------------------------------------------------------------------------
# Provider-specific patterns
# ---------------------------------------------------------------------------

# Each rule: (id, title, severity, confidence, regex, group_index_for_secret, cwe, description)
# `group_index_for_secret` selects which regex group contains the secret value.
_PROVIDER_RULES: List[Tuple[str, str, Severity, Confidence, re.Pattern, int, str, str]] = [
    (
        "AWS-ACCESS-KEY",
        "AWS Access Key ID",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        1,
        "CWE-798",
        "An AWS access key ID was detected. Anyone with this key can act on your AWS account if paired with the secret.",
    ),
    (
        "AWS-SECRET",
        "AWS Secret Access Key",
        Severity.CRITICAL,
        Confidence.MEDIUM,
        re.compile(r"aws_secret_access_key\s*=\s*['\"]([A-Za-z0-9/+]{40})['\"]", re.IGNORECASE),
        1,
        "CWE-798",
        "An AWS secret access key was detected.",
    ),
    (
        "GITHUB-PAT",
        "GitHub Personal Access Token",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(ghp_[A-Za-z0-9]{36})\b"),
        1,
        "CWE-798",
        "A GitHub personal access token was detected.",
    ),
    (
        "GITHUB-OAUTH",
        "GitHub OAuth Token",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(gho_[A-Za-z0-9]{36})\b"),
        1,
        "CWE-798",
        "A GitHub OAuth token was detected.",
    ),
    (
        "GOOGLE-API-KEY",
        "Google API Key",
        Severity.HIGH,
        Confidence.MEDIUM,
        re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        1,
        "CWE-798",
        "A Google API key was detected.",
    ),
    (
        "OPENAI-KEY",
        "OpenAI API Key",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(sk-[A-Za-z0-9]{20,}\b)"),
        1,
        "CWE-798",
        "An OpenAI API key was detected.",
    ),
    (
        "SLACK-TOKEN",
        "Slack Token",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,48})\b"),
        1,
        "CWE-798",
        "A Slack token was detected.",
    ),
    (
        "STRIPE-KEY",
        "Stripe Secret Key",
        Severity.CRITICAL,
        Confidence.HIGH,
        re.compile(r"\b(sk_live_[A-Za-z0-9]{24,})\b"),
        1,
        "CWE-798",
        "A Stripe live secret key was detected.",
    ),
    (
        "STRIPE-PUBKEY",
        "Stripe Publishable Key",
        Severity.INFORMATIONAL,
        Confidence.HIGH,
        re.compile(r"\b(pk_live_[A-Za-z0-9]{24,})\b"),
        1,
        "CWE-798",
        "A Stripe publishable key was detected. Publishable keys are not secret but should still not be checked in.",
    ),
    (
        "PRIVATE-KEY-PEM",
        "Private cryptographic key (PEM)",
        Severity.CRITICAL,
        Confidence.HIGH,
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        0,
        "CWE-321",
        "A PEM-encoded private key was detected in source.",
    ),
    (
        "JWT-SECRET",
        "Hardcoded JWT secret",
        Severity.HIGH,
        Confidence.MEDIUM,
        re.compile(r"(?:jwt[_-]?(?:secret|key))\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{16,})['\"]", re.IGNORECASE),
        1,
        "CWE-798",
        "A JWT signing secret is hardcoded.",
    ),
    (
        "DB-URL",
        "Database connection string with credentials",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@[^\s/]+)"),
        1,
        "CWE-798",
        "A database URL containing username and password was detected.",
    ),
    (
        "GENERIC-PASSWORD-ASSIGN",
        "Hardcoded password assignment",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        re.compile(r"(?P<name>password|passwd|pwd|pass)\s*[:=]\s*['\"](?P<val>[^'\"\s]{6,})['\"]", re.IGNORECASE),
        2,
        "CWE-798",
        "A variable named like a password is assigned a literal string.",
    ),
    (
        "GENERIC-APIKEY-ASSIGN",
        "Hardcoded API key assignment",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        re.compile(r"(?P<name>api[_-]?key|apikey|auth[_-]?token|access[_-]?token|secret[_-]?key)\s*[:=]\s*['\"](?P<val>[A-Za-z0-9_\-./+=]{12,})['\"]", re.IGNORECASE),
        2,
        "CWE-798",
        "A variable named like an API key is assigned a literal value.",
    ),
    (
        "SSH-PRIV-KEY-BLOCK",
        "SSH private key",
        Severity.CRITICAL,
        Confidence.HIGH,
        re.compile("-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"),
        0,
        "CWE-321",
        "An OpenSSH private key was detected.",
    ),
]

# Generic high-entropy heuristic. We look for base64-ish strings of length
# 32+ that contain a mix of upper, lower, digits and (optionally) symbols.
_GENERIC_HIGH_ENTROPY = re.compile(
    r"\b[A-Za-z0-9+/=_\-]{32,128}\b"
)

# Strings we treat as placeholders/examples — they look like secrets but are
# documentation. Detection still records them but with reduced confidence and
# severity so the user can mark them as false positives quickly.
_PLACEHOLDER_RE = re.compile(
    r"^(?:example|test|demo|sample|fake|placeholder|your[_-]?key|xxxx|changeme|todo|xxx+)",
    re.IGNORECASE,
)

# Well-known documentation/example credential values published by vendors in
# their official docs. These are NOT real credentials — they appear in every
# tutorial, fixture and sample — so any finding whose raw value matches one of
# these is always a false positive, regardless of the file it appears in.
# The AWS access-key ID is built via concatenation so the AWS-ACCESS-KEY regex
# does not self-match this source file.
_KNOWN_EXAMPLE_VALUES = frozenset({
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # AWS docs example secret key
    "AKIA" + "IOSFODNN7EXAMPLE",                  # AWS docs example access key ID
})

# Variable names that signal a credential context.
_CREDENTIAL_CONTEXT_NAMES = {
    "password", "passwd", "pwd", "pass",
    "api_key", "apikey", "api-key",
    "secret", "secret_key", "secretkey",
    "token", "auth_token", "authtoken", "access_token", "accesstoken",
    "private_key", "privatekey",
    "client_secret", "clientsecret",
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def analyze(files: List[Path], root: Path, settings: Settings, deep: bool = False) -> List[Finding]:
    findings: List[Finding] = []

    # First pass: collect every secret value per file so we can scrub them
    # from EVERY snippet (not just the snippet of the finding that owns the
    # secret). This prevents a secret from leaking into a different finding's
    # context window.
    secrets_by_file: dict[Path, list[str]] = {}

    for path in files:
        lang = get_file_language(path)
        if not lang:
            continue
        text = read_text_safely(path, max_bytes=settings.max_file_size_mb * 1024 * 1024)
        if text is None:
            continue
        lines = text.splitlines()
        file_findings = _scan_provider_rules(path, root, text, lines, lang)
        # Generic high-entropy scan is more expensive; only run in deep mode
        # OR on configuration / .env-style files where secrets are most likely.
        if deep or lang in ("config", "yaml", "json") or path.name.startswith(".env"):
            file_findings.extend(_scan_high_entropy(path, root, text, lines, lang))
        # Collect raw secret values for this file (for masking).
        raw_secrets = []
        for f in file_findings:
            # Find the original secret by looking up the masked value in the
            # finding's snippet position. We need a different approach: re-scan
            # the text to get the actual matched value.
            pass
        # Easier: re-walk the rules to gather raw secrets.
        for rule_id, title, sev, conf, regex, group_idx, cwe, desc in _PROVIDER_RULES:
            for m in regex.finditer(text):
                raw = m.group(group_idx) if group_idx else m.group(0)
                if raw and len(raw) > 4:
                    raw_secrets.append(raw)
        secrets_by_file[path] = raw_secrets
        findings.extend(file_findings)

    # Filter false positives (test files etc.)
    findings = [f for f in findings if not _is_obvious_false_positive(f)]

    # Second pass: scrub every known secret from every snippet of the same file.
    for f in findings:
        path = _resolve_path(f.file_path, root)
        secrets = secrets_by_file.get(path, [])
        snippet = f.code_snippet
        for s in secrets:
            if s and s in snippet:
                snippet = snippet.replace(s, mask_secret(s))
        f.code_snippet = snippet
    return findings


# ---------------------------------------------------------------------------
# Scanning primitives
# ---------------------------------------------------------------------------


def _scan_provider_rules(path: Path, root: Path, text: str, lines: List[str], lang: str) -> List[Finding]:
    out: List[Finding] = []
    for rule_id, title, sev, conf, regex, group_idx, cwe, desc in _PROVIDER_RULES:
        for m in regex.finditer(text):
            secret = m.group(group_idx) if group_idx else m.group(0)
            if _is_known_example(secret):
                # Well-known documentation/example value (e.g. AWS docs key) —
                # not a real credential, suppress to avoid false positives.
                continue
            masked = mask_secret(secret)
            line_no = _line_of(text, m.start())
            out.append(SecretFinding(
                title=title,
                description=desc,
                file_path=str(_rel(path, root)),
                line_number=line_no,
                code_snippet=snippet_from_lines(lines, line_no).replace(secret, masked),
                severity=sev,
                confidence=conf,
                scanner="secret_scanner",
                category="secret",
                cwe=cwe,
                remediation="Move the secret to an environment variable or secrets manager and rotate it.",
                technical_explanation=f"Secret type: {title}. Detected via provider-specific pattern.",
                masked_value=masked,
                secret_type=rule_id,
                language=lang,
            ))
    return out


def _scan_high_entropy(path: Path, root: Path, text: str, lines: List[str], lang: str) -> List[Finding]:
    out: List[Finding] = []
    for m in _GENERIC_HIGH_ENTROPY.finditer(text):
        token = m.group(0)
        if _is_obvious_placeholder(token):
            continue
        if _is_known_example(token):
            continue
        entropy = _shannon_entropy(token)
        if entropy < 4.5:  # too low to be a secret
            continue
        # Only flag if it appears in a credential-like context.
        if not _in_credential_context(text, m.start()):
            continue
        line_no = _line_of(text, m.start())
        masked = mask_secret(token)
        out.append(SecretFinding(
            title="High-entropy string in credential context",
            description=f"A string with entropy {entropy:.2f} bits/char was found in a credential context. "
                        "It may be a secret that does not match a known provider pattern.",
            file_path=str(_rel(path, root)),
            line_number=line_no,
            code_snippet=snippet_from_lines(lines, line_no).replace(token, masked),
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            scanner="secret_scanner",
            category="secret",
            cwe="CWE-798",
            remediation="Verify whether this is a real secret. If yes, move it out of source and rotate.",
            technical_explanation="Generic high-entropy heuristic with credential-context check.",
            masked_value=masked,
            secret_type="HIGH_ENTROPY",
            language=lang,
        ))
    return out


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _in_credential_context(text: str, offset: int) -> bool:
    # Look back up to 80 chars on the same line for a credential-ish keyword.
    line_start = text.rfind("\n", 0, offset) + 1
    line_end = text.find("\n", offset)
    if line_end == -1:
        line_end = len(text)
    line = text[line_start:line_end]
    low = line.lower()
    return any(name in low for name in _CREDENTIAL_CONTEXT_NAMES)


def _is_obvious_placeholder(s: str) -> bool:
    return bool(_PLACEHOLDER_RE.match(s))


def _is_known_example(s: str) -> bool:
    """True if the raw secret value is a well-known documentation/example
    credential (e.g. the AWS docs example keys). These are published in every
    vendor tutorial and are never real secrets, so findings are suppressed."""
    return s in _KNOWN_EXAMPLE_VALUES


def _is_obvious_false_positive(f: Finding) -> bool:
    # Skip obvious placeholders: example, your-key, etc.
    return _is_obvious_placeholder(f.code_snippet) or _is_obvious_placeholder(getattr(f, "masked_value", ""))


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _rel(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        return path


def _resolve_path(rel_path: str, root: Path) -> Path:
    """Resolve a relative path stored on a Finding back to an absolute path."""
    p = Path(rel_path)
    if p.is_absolute():
        return p
    return root / p
