"""Bug detection engine.

Catches a broad set of bug-prone patterns across languages using regex
heuristics. The Python-specific structural checks (syntax errors, unused
imports, unreachable code) live in :mod:`darkscan.scanner.static_analysis`.

Detected categories:
  - Undefined / unused variables (regex-based, language-agnostic)
  - Incorrect imports (missing module identifiers)
  - Suspicious conditional logic (assignment in condition, == True)
  - Potential null-reference errors
  - Unhandled exceptions (broad catches)
  - Duplicate code (line-level)
  - Dangerous shell commands
  - Unsafe temporary file handling
  - Potential race conditions (TOCTOU on os.path.exists + open)
  - Incorrect configuration (debug=True in code, etc.)
  - Suspicious file permissions (chmod 0o777)
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, Severity
from darkscan.utils.helpers import (
    get_file_language,
    offset_in_spans,
    python_string_comment_spans,
    read_text_safely,
    snippet_from_lines,
)
from darkscan.utils.logger import get_logger

log = get_logger()

# Optional per-file progress hook: on_file(path, status) with status in
# {"ok", "skipped", "failed"}. Passed by the scan pipeline.
FileHook = Optional[Callable[[Path, str], None]]


# ---------------------------------------------------------------------------
# Rule registry. Each rule: (id, title, severity, confidence, regex, lang, cwe, desc, fix)
# ---------------------------------------------------------------------------

Rules = List[Tuple[str, str, Severity, Confidence, re.Pattern, str, str, str, str]]

_RULES: Rules = [
    (
        "BUG-DANGEROUS-SHELL",
        "Dangerous shell command",
        Severity.HIGH,
        Confidence.MEDIUM,
        re.compile(r"\b(?:rm\s+-rf\s+/|mkfs\.[a-z]+\s+/dev/|dd\s+if=.*of=/dev/|:\(\)\s*\{\s*:\|:&\s*\}\s*;:)"),
        "shell",
        "CWE-78",
        "A dangerous shell command was detected that can destroy data or cause a fork bomb.",
        "Review the command. Never run 'rm -rf /' or fork bombs. Use explicit paths and bounds.",
    ),
    (
        "BUG-DEBUG-TRUE",
        "Debug mode enabled",
        Severity.MEDIUM,
        Confidence.HIGH,
        re.compile(r"\bdebug\s*=\s*True\b"),
        "python",
        "CWE-489",
        "Debug mode is enabled in code, which may leak information or weaken security in production.",
        "Set DEBUG=False in production and load it from environment configuration.",
    ),
    (
        "BUG-ASSIGN-IN-COND",
        "Assignment inside condition",
        Severity.LOW,
        Confidence.MEDIUM,
        re.compile(r"\bif\s*\([^=]==?[^=]"),
        "javascript",
        "CWE-480",
        "An assignment appears inside an if-condition which is often a typo for '==' comparison.",
        "Replace '=' with '==' or move the assignment out of the condition.",
    ),
    (
        "BUG-EQ-TRUE",
        "Comparison to boolean literal",
        Severity.INFORMATIONAL,
        Confidence.HIGH,
        re.compile(r"==\s*(?:True|False)\b"),
        "python",
        "CWE-1024",
        "Comparing to True/False explicitly is non-idiomatic and error-prone.",
        "Use 'if x:' or 'if not x:' instead of 'if x == True:'.",
    ),
    (
        "BUG-CHMOD-777",
        "World-writable file permission",
        Severity.MEDIUM,
        Confidence.HIGH,
        re.compile(r"\bos\.chmod\s*\([^)]*0o?777\b"),
        "python",
        "CWE-732",
        "chmod 0o777 grants read/write/execute to everyone, weakening access control.",
        "Use the least permissive mask that still allows the application to work (e.g. 0o644).",
    ),
    (
        "BUG-MKTEMP",
        "Insecure temporary file",
        Severity.MEDIUM,
        Confidence.HIGH,
        re.compile(r"\b(?:os\.|tempfile\.)?mktemp\b"),
        "python",
        "CWE-377",
        "mktemp is predictable and vulnerable to race conditions (TOCTOU).",
        "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile() instead.",
    ),
    (
        "BUG-EXISTS-CHECK",
        "TOCTOU race (os.path.exists check before open)",
        Severity.LOW,
        Confidence.MEDIUM,
        re.compile(r"if\s+os\.path\.exists\b"),
        "python",
        "CWE-367",
        "Checking existence then opening the file creates a time-of-check/time-of-use race.",
        "Open the file directly and handle the resulting FileNotFoundError, or use os.open() with O_CREAT|O_EXCL.",
    ),
    (
        "BUG-ASSERT-SIDE-EFFECT",
        "assert used for runtime checks",
        Severity.LOW,
        Confidence.MEDIUM,
        re.compile(r"\bassert\s+\w+\s*[=!<>]"),
        "python",
        "CWE-617",
        "assert statements are removed when Python runs with -O, so they cannot enforce invariants.",
        "Raise an explicit exception (e.g. ValueError) for runtime checks.",
    ),
    (
        "BUG-PRINT-SECRET",
        "Possible secret printed to stdout",
        Severity.MEDIUM,
        Confidence.LOW,
        re.compile(r"\bprint\s*\(\s*(?:password|passwd|secret|api_key|token|apikey)\b", re.IGNORECASE),
        "python",
        "CWE-532",
        "A variable that looks like a secret is being printed, which would leak it to logs.",
        "Never print credentials. Use a masked logger.",
    ),
    (
        "BUG-GENERIC-EXCEPT",
        "Catch-all exception handler",
        Severity.LOW,
        Confidence.MEDIUM,
        re.compile(r"\bcatch\s*\(\s*(?:Exception|Throwable|Error)\s+\w+\s*\)"),
        "java",
        "CWE-396",
        "Catching broad exception types hides bugs.",
        "Catch the specific exception type you expect.",
    ),
    (
        "BUG-CONSOLE-LOG-SECRET",
        "Possible secret logged to console",
        Severity.MEDIUM,
        Confidence.LOW,
        re.compile(r"console\.log\s*\(\s*(?:password|secret|token|api_key|apikey)\b", re.IGNORECASE),
        "javascript",
        "CWE-532",
        "A variable that looks like a secret is logged to the browser/server console.",
        "Remove the log statement or mask the value before logging.",
    ),
    (
        "BUG-FOPEN-NO-CHECK",
        "File opened without checking return value",
        Severity.LOW,
        Confidence.LOW,
        re.compile(r"\bfopen\s*\([^)]+\)\s*;(?!\s*if)"),
        "c",
        "CWE-690",
        "The return value of fopen() is not checked before use, risking a NULL pointer dereference.",
        "Always check the return value of fopen() for NULL before using the FILE*.",
    ),
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def analyze(files: List[Path], root: Path, settings: Settings, on_file: FileHook = None) -> List[Finding]:
    findings: List[Finding] = []
    duplicate_candidates: Dict[str, List[Tuple[Path, int]]] = defaultdict(list)
    # Rules engine (v1.1): skip rules disabled in application settings.
    disabled_rules = set(getattr(settings, "disabled_rule_ids", None) or [])

    for path in files:
        lang = get_file_language(path)
        if not lang:
            continue
        text = read_text_safely(path, max_bytes=settings.max_file_size_mb * 1024 * 1024)
        if text is None:
            if on_file:
                on_file(path, "skipped")
            continue
        try:
            lines = text.splitlines()
            # Python only: skip matches that START inside a string literal or
            # comment (documentation / test data, not executable code).
            py_spans = (python_string_comment_spans(text)
                        if lang == "python" else [])
            for rule_id, title, sev, conf, regex, rule_lang, cwe, desc, fix in _RULES:
                if rule_lang != lang:
                    continue
                if rule_id in disabled_rules:
                    continue
                for m in regex.finditer(text):
                    if (py_spans and rule_id != "BUG-DANGEROUS-SHELL"
                            and offset_in_spans(m.start(), py_spans)):
                        # BUG-DANGEROUS-SHELL is exempt: a destructive command
                        # inside a string can still be executed by the program.
                        continue
                    line_no = _line_of(text, m.start())
                    findings.append(_mk_finding(
                        rule_id=rule_id,
                        title=title,
                        description=desc,
                        path=path,
                        root=root,
                        line=line_no,
                        snippet=snippet_from_lines(lines, line_no),
                        severity=sev,
                        confidence=conf,
                        cwe=cwe,
                        remediation=fix,
                        language=lang,
                    ))
            # Track duplicate lines (10+ char tokens, identical in many files)
            _track_duplicates(path, lines, duplicate_candidates)
        except Exception as exc:  # a single broken file must not kill the scan
            log.warning("bug_detection: failed to analyze %s: %s", path, exc)
            if on_file:
                on_file(path, "failed")
            continue
        if on_file:
            on_file(path, "ok")

    # Emit duplicate-code findings if a normalised line appears in 3+ files
    findings.extend(_emit_duplicates(duplicate_candidates, root))

    return findings


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _rel(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        return path


def _mk_finding(*, rule_id, title, description, path, root, line, snippet, severity,
                confidence, cwe="", remediation="", language="") -> Finding:
    return Finding(
        title=title,
        description=description,
        file_path=str(_rel(path, root)),
        line_number=line,
        code_snippet=snippet,
        severity=severity,
        confidence=confidence,
        scanner="bug_detection",
        category="bug",
        rule_id=rule_id,
        cwe=cwe,
        remediation=remediation,
        language=language,
    )


def _track_duplicates(path: Path, lines: List[str], sink: Dict[str, List[Tuple[Path, int]]]) -> None:
    seen_in_file: set[str] = set()
    for i, raw in enumerate(lines, start=1):
        norm = raw.strip().lower()
        if len(norm) < 12:
            continue
        if norm in ("return true;", "return false;", "pass", "break", "continue"):
            continue
        if norm in seen_in_file:
            continue
        seen_in_file.add(norm)
        sink[norm].append((path, i))


def _emit_duplicates(sink: Dict[str, List[Tuple[Path, int]]], root: Path) -> List[Finding]:
    out: List[Finding] = []
    for norm, locations in sink.items():
        if len(locations) < 3:
            continue
        files = sorted({str(_rel(p, root)) for p, _ in locations})
        out.append(Finding(
            title="Duplicate code fragment",
            description=f"Identical line appears in {len(locations)} locations across {len(files)} files.",
            file_path=files[0],
            line_number=locations[0][1],
            code_snippet=norm[:160],
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            scanner="bug_detection",
            category="bug",
            cwe="CWE-1024",
            technical_explanation="Repeated code indicates a missed abstraction; bugs in one copy must be fixed in all.",
            remediation="Extract the duplicated logic into a shared helper.",
            references=[],
            language="multi",
        ))
    return out
