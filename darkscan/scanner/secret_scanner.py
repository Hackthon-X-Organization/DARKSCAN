"""Advanced secret scanner.

Detects API keys, access tokens, passwords, SSH private keys, database URLs,
cloud credentials, JWT secrets, private cryptographic keys and authentication
tokens using:

  - High-confidence regex patterns (provider-specific)
  - Generic high-entropy string detection (Shannon entropy)
  - Contextual detection (variable names like ``api_key = "..."``)
  - False-positive filtering (test values, examples, placeholders)
  - File-level checks (committed .env files, private key files)

Every secret detected is masked via :func:`darkscan.models.mask_secret` before
being placed on the Finding object. The raw value NEVER enters the database,
the reports or the GUI.

This module also exposes :func:`collect_raw_secrets`, an in-memory helper the
scan pipeline uses to scrub raw secret values out of the snippets of ALL
findings (from every engine) before they are persisted or rendered.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, SecretFinding, Severity, mask_secret
from darkscan.utils.helpers import (
    PRIVATE_KEY_FILENAMES,
    SECRET_FILE_SUFFIXES,
    get_file_language,
    is_secret_interesting_file,
    read_text_safely,
    snippet_from_lines,
)
from darkscan.utils.logger import get_logger

log = get_logger()

# Optional per-file progress hook: on_file(path, status) with status in
# {"ok", "skipped", "failed"}. Passed by the scan pipeline.
FileHook = Optional[Callable[[Path, str], None]]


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
    # ---------------------------------------------------------------------
    # Additional provider rules (incremental upgrade — additive only).
    # ---------------------------------------------------------------------
    (
        "GITLAB-PAT",
        "GitLab Personal Access Token",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(glpat-[0-9A-Za-z\-_]{20,})\b"),
        1,
        "CWE-798",
        "A GitLab personal access token was detected.",
    ),
    (
        "GCP-OAUTH-CLIENT-SECRET",
        "Google Cloud OAuth Client Secret",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(GOCSPX-[0-9A-Za-z\-_]{28,})\b"),
        1,
        "CWE-798",
        "A Google Cloud OAuth client secret was detected.",
    ),
    (
        "AZURE-STORAGE-ACCOUNT-KEY",
        "Azure Storage Account Key",
        Severity.HIGH,
        Confidence.MEDIUM,
        re.compile(r"AccountKey=([A-Za-z0-9+/]{88}==)"),
        1,
        "CWE-798",
        "An Azure storage account key was detected. It grants full read/write access to the storage account.",
    ),
    (
        "JWT-TOKEN",
        "Embedded JWT token",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,})\b"),
        1,
        "CWE-798",
        "A JSON Web Token was embedded in source. Tokens may encode session claims; embedded "
        "long-lived tokens leak identity and can be replayed.",
    ),
    (
        "PYPI-TOKEN",
        "PyPI upload token",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(pypi-[A-Za-z0-9_]{20,})\b"),
        1,
        "CWE-798",
        "A PyPI package-upload token was detected. Anyone with it can publish releases under your project name.",
    ),
    (
        "HUGGINGFACE-TOKEN",
        "Hugging Face access token",
        Severity.MEDIUM,
        Confidence.HIGH,
        re.compile(r"\b(hf_[A-Za-z0-9]{34})\b"),
        1,
        "CWE-798",
        "A Hugging Face access token was detected.",
    ),
    (
        "NPM-TOKEN",
        "npm publish token",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        1,
        "CWE-798",
        "An npm automation/publish token was detected.",
    ),
    (
        "ANTHROPIC-KEY",
        "Anthropic API key",
        Severity.HIGH,
        Confidence.HIGH,
        re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b"),
        1,
        "CWE-798",
        "An Anthropic API key was detected.",
    ),
    (
        "TELEGRAM-BOT-TOKEN",
        "Telegram bot token",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        re.compile(r"\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})\b"),
        1,
        "CWE-798",
        "A Telegram bot token was detected. Anyone with it can fully control the bot.",
    ),
    (
        "SLACK-WEBHOOK",
        "Slack incoming webhook URL",
        Severity.MEDIUM,
        Confidence.HIGH,
        re.compile(r"(hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9]+)"),
        1,
        "CWE-798",
        "A Slack incoming webhook URL was detected; it can be abused to spam or phish via your workspace.",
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

# Files that should be scanned for secrets even though they carry no
# recognized language extension (get_file_language returns "" for them).
# Kept as module aliases of the shared helpers for backward compatibility.
_PRIVATE_KEY_FILENAMES = PRIVATE_KEY_FILENAMES
_SECRET_FILE_SUFFIXES = SECRET_FILE_SUFFIXES


def _is_secret_interesting_file(path: Path) -> bool:
    return is_secret_interesting_file(path)


def analyze(files: List[Path], root: Path, settings: Settings, deep: bool = False,
            on_file: FileHook = None) -> List[Finding]:
    findings: List[Finding] = []

    # First pass: scan every file, then scrub ALL raw secret values (provider
    # matches AND generic entropy tokens) from every snippet of the same file.
    # This prevents a secret from leaking into a different finding's context
    # window — or into a finding produced by a different engine.
    secrets_by_file: dict[Path, List[str]] = {}

    for path in files:
        lang = get_file_language(path)
        if not lang and not _is_secret_interesting_file(path):
            continue
        text = read_text_safely(path, max_bytes=settings.max_file_size_mb * 1024 * 1024)
        if text is None:
            if on_file:
                on_file(path, "skipped")
            continue
        try:
            lines = text.splitlines()
            file_findings = _scan_provider_rules(path, root, text, lines, lang)
            # Generic high-entropy scan is more expensive; only run in deep mode
            # OR on configuration / .env-style files where secrets are most likely.
            if deep or lang in ("config", "yaml", "json") or path.name.startswith(".env"):
                file_findings.extend(_scan_high_entropy(path, root, text, lines, lang))
            # File-level policy checks (committed .env files, key material on disk).
            file_findings.extend(_scan_file_level(path, root, lang, lines))
            # Deduplicate overlapping matches (e.g. an OpenSSH PEM header hits
            # both the generic PEM rule and the OpenSSH rule).
            file_findings = _dedupe_secrets(file_findings)
        except Exception as exc:  # a single broken file must not kill the scan
            log.warning("secret_scanner: failed to analyze %s: %s", path, exc)
            if on_file:
                on_file(path, "failed")
            continue
        if on_file:
            on_file(path, "ok")
        findings.extend(file_findings)

    # Collect every raw secret per file (provider matches AND entropy tokens)
    # so they can be scrubbed from every snippet below.
    secrets_by_file = collect_raw_secrets(files, root, settings, deep=deep)

    # Filter false positives (test files etc.)
    findings = [f for f in findings if not _is_obvious_false_positive(f)]

    # Second pass: scrub every known secret from every snippet of the same file.
    _scrub_findings(findings, secrets_by_file, root)
    return findings


def collect_raw_secrets(
    files: List[Path],
    root: Path,
    settings: Settings,
    deep: bool = False,
) -> Dict[str, List[str]]:
    """Return a mapping ``relative file path -> [raw secret values]``.

    Provider-pattern matches AND generic high-entropy tokens are included, so
    the scan pipeline can scrub BOTH kinds out of the snippets of ALL findings
    (including findings from other engines such as vulnerability_detection).

    The raw values exist only in this in-memory mapping for the duration of
    the scan; they are never logged, stored, or emitted anywhere.
    """
    out: Dict[str, List[str]] = {}
    for path in files:
        lang = get_file_language(path)
        if not lang and not _is_secret_interesting_file(path):
            continue
        text = read_text_safely(path, max_bytes=settings.max_file_size_mb * 1024 * 1024)
        if text is None:
            continue
        raws: List[str] = []
        for _rule_id, _title, _sev, _conf, regex, group_idx, _cwe, _desc in _PROVIDER_RULES:
            for m in regex.finditer(text):
                raw = m.group(group_idx) if group_idx else m.group(0)
                if raw and len(raw) > 4 and not _is_known_example(raw):
                    raws.append(raw)
        if deep or lang in ("config", "yaml", "json") or path.name.startswith(".env"):
            for m in _GENERIC_HIGH_ENTROPY.finditer(text):
                token = m.group(0)
                if _is_obvious_placeholder(token) or _is_known_example(token):
                    continue
                if _shannon_entropy(token) < 4.5:
                    continue
                if not _in_credential_context(text, m.start()):
                    continue
                raws.append(token)
        if raws:
            out[str(_rel(path, root))] = raws
    return out


def scrub_findings(findings: List[Finding], secrets_by_file: Dict[str, List[str]],
                   root: Path) -> None:
    """Public scrub helper: mask every known raw secret inside the snippet and
    description fields of ALL findings (any scanner). See :meth:`_scrub_findings`."""
    _scrub_findings(findings, secrets_by_file, root)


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
            if "***" in secret:
                # Already-masked values (asterisk runs) are placeholders —
                # they appear in documentation, test assertions and in
                # DARKSCAN's own reports. A masked string can never be a
                # working credential, so scanning it again only creates noise.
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
# File-level policy checks
# ---------------------------------------------------------------------------

_ENV_FILE_RE = re.compile(r"^\.env(\..+)?$", re.IGNORECASE)


def _scan_file_level(path: Path, root: Path, lang: str, lines: List[str]) -> List[Finding]:
    """Findings about the FILE ITSELF rather than a value inside it:
    committed environment files and private key files sitting in the tree."""
    out: List[Finding] = []
    name = path.name
    rel = str(_rel(path, root))
    if _ENV_FILE_RE.match(name):
        # An .env file with actual content (skip empty/example files).
        content_lines = [l for l in lines if l.strip() and not l.strip().startswith("#")]
        if content_lines:
            snippet_lines = [l for l in lines[:12]]
            snippet = "\n".join(snippet_lines)
            # Scrub any KEY=VALUE values in the snippet preview.
            snippet = re.sub(r"(?i)^(\s*[A-Z0-9_]+=)(.+)$", r"\1********", snippet, flags=re.MULTILINE)
            out.append(SecretFinding(
                title="Environment file committed to repository",
                description=f"The environment file '{name}' is present in the project tree. "
                            "Environment files frequently contain live credentials and are easily "
                            "committed by accident.",
                file_path=rel,
                line_number=1,
                code_snippet=snippet,
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                scanner="secret_scanner",
                category="secret",
                cwe="CWE-312",
                remediation="Remove the .env file from version control, add it to .gitignore, "
                            "rotate any credentials it contains, and keep only a .env.example template.",
                technical_explanation="Detection method: committed-dotenv policy check (file-level).",
                masked_value="********",
                secret_type="ENV-FILE-COMMITTED",
                language=lang or "config",
            ))
    base = name.lower()
    is_key_file = base in _PRIVATE_KEY_FILENAMES
    if not is_key_file and base.endswith(_SECRET_FILE_SUFFIXES):
        # Only read the first 64 KB to find the PEM header (never load the
        # whole file just for this check).
        head = read_text_safely(path, max_bytes=65536) or ""
        is_key_file = "PRIVATE KEY" in head[:4096]
    if is_key_file:
        out.append(SecretFinding(
            title="Private key file present in project",
            description=f"The file '{name}' appears to contain private key material stored inside the "
                        "project directory. If the project is version-controlled or shared, the key "
                        "is exposed to everyone with access.",
            file_path=rel,
            line_number=1,
            code_snippet="",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            scanner="secret_scanner",
            category="secret",
            cwe="CWE-321",
            remediation="Move the key outside the project (e.g. ~/.ssh with correct permissions), "
                        "remove it from version control and rotate the key.",
            technical_explanation="Detection method: private-key file policy check (file-level).",
            masked_value="********",
            secret_type="PRIVATE-KEY-FILE",
            language=lang or "",
        ))
    return out


def _file_readable(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _dedupe_secrets(findings: List[Finding]) -> List[Finding]:
    """Collapse overlapping secret matches at the same location with the same
    masked value (e.g. an OpenSSH key header matched by two PEM rules)."""
    seen: dict[Tuple[str, int, str], Finding] = {}
    out: List[Finding] = []
    for f in findings:
        key = (f.file_path, f.line_number, getattr(f, "masked_value", ""))
        existing = seen.get(key)
        if existing is None:
            seen[key] = f
            out.append(f)
        else:
            # Keep the higher-severity/confidence variant.
            if f.severity.rank > existing.severity.rank or (
                f.severity.rank == existing.severity.rank
                and f.confidence.rank > existing.confidence.rank
            ):
                out[out.index(existing)] = f
                seen[key] = f
    return out


# ---------------------------------------------------------------------------
# Raw-secret scrubbing (pipeline-wide protection)
# ---------------------------------------------------------------------------

_SCRUBBABLE_FIELDS = ("code_snippet", "description", "technical_explanation")


def _scrub_findings(findings: List[Finding], secrets_by_file: Dict[str, List[str]],
                    root: Path) -> None:
    """Mask every known raw secret in the scrub-able text fields of ALL findings.

    Findings are keyed to their source file via the relative path recorded on
    the Finding; findings whose file has no recorded secrets are also checked
    against every known secret (cheap substring replace) so a credential shown
    in a neighbouring file's context can never leak either.
    """
    all_raws: List[str] = []
    for raws in secrets_by_file.values():
        all_raws.extend(raws)
    if not all_raws:
        return
    # Longest first so that overlapping values (a token embedded in a longer
    # database URL) are masked completely.
    all_raws = sorted(set(all_raws), key=len, reverse=True)

    for f in findings:
        local = secrets_by_file.get(f.file_path, [])
        candidates = set(local) | set(all_raws)
        for field in _SCRUBBABLE_FIELDS:
            text = getattr(f, field, "")
            if not text:
                continue
            for raw in candidates:
                if raw and raw in text:
                    text = text.replace(raw, mask_secret(raw))
            if text != getattr(f, field, ""):
                setattr(f, field, text)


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
