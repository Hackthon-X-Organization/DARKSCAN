"""Static analysis — the engine that parses source files.

For Python we use the standard-library :mod:`ast` module to give real,
accurate structural information (undefined names, unused imports, unreachable
code, etc). For other languages we fall back to a regex-based heuristics
layer in :mod:`darkscan.scanner.bug_detection`.

The output of this engine is :class:`darkscan.models.Finding` objects with
``category='static'`` or ``category='bug'`` (delegated).
"""

from __future__ import annotations

import ast
import io
import tokenize
from pathlib import Path
from typing import Callable, List, Optional

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, Severity
from darkscan.utils.helpers import get_file_language, read_text_safely, snippet_from_lines
from darkscan.utils.logger import get_logger

log = get_logger()

# Optional per-file progress hook: on_file(path, status) with status in
# {"ok", "skipped", "failed"}. The scan pipeline passes this to keep the
# file counters accurate and to check cancellation between files.
FileHook = Optional[Callable[[Path, str], None]]


def analyze(files: List[Path], root: Path, settings: Settings, on_file: FileHook = None) -> List[Finding]:
    findings: List[Finding] = []
    for path in files:
        lang = get_file_language(path)
        if lang != "python":
            continue
        # Dependency manifests (requirements.txt, pyproject.toml, Pipfile, ...)
        # are labelled "python" for the dependency scanner, but they are NOT
        # Python source: parsing them with the AST produced bogus
        # STATIC-SYNTAX-ERROR findings. Only real Python source files are
        # AST-analyzed.
        if path.suffix.lower() not in (".py", ".pyi", ".pyw"):
            if on_file:
                on_file(path, "skipped")
            continue
        text = read_text_safely(path, max_bytes=settings.max_file_size_mb * 1024 * 1024)
        if text is None:
            if on_file:
                on_file(path, "skipped")
            continue
        try:
            findings.extend(_analyze_python(path, text, root))
        except Exception as exc:  # a single broken file must not kill the scan
            log.warning("static_analysis: failed to analyze %s: %s", path, exc)
            if on_file:
                on_file(path, "failed")
            continue
        if on_file:
            on_file(path, "ok")
    return findings


# ---------------------------------------------------------------------------
# Python AST analysis
# ---------------------------------------------------------------------------


class _StaticVisitor(ast.NodeVisitor):
    """Collects syntactic issues inside one Python module."""

    def __init__(self, path: Path, root: Path, lines: List[str]) -> None:
        self.path = path
        self.root = root
        self.lines = lines
        self.findings: List[Finding] = []

        # Tracked symbol tables
        self.imported_names: dict[str, int] = {}  # name -> line
        self.used_names: set[str] = set()
        self.defined_names: set[str] = set()
        self.global_assigns: dict[str, int] = {}

    # -- imports ------------------------------------------------------

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self.imported_names[local] = node.lineno
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "__future__":
            # __future__ imports (e.g. `from __future__ import annotations`)
            # are compiler directives: they are never "used" by name but are
            # meaningful. Never report them as unused.
            self.generic_visit(node)
            return
        for alias in node.names:
            if alias.name == "*":
                self.findings.append(self._mk(
                    rule_id="STATIC-WILDCARD-IMPORT",
                    title="Wildcard import",
                    description=f"'from {node.module} import *' imports the entire namespace, "
                                "which makes static analysis and refactoring harder and can shadow builtins.",
                    line=node.lineno,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    cwe="CWE-1124",
                    owasp="",
                    remediation="Import only the names you need, e.g. 'from package import name1, name2'.",
                    explanation="Wildcard imports pollute the module namespace and obscure provenance.",
                ))
                continue
            local = alias.asname or alias.name
            self.imported_names[local] = node.lineno
        self.generic_visit(node)

    # -- function/class defs -----------------------------------------

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)
        self.defined_names.add(node.name)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.defined_names.add(node.name)
        self.generic_visit(node)

    # -- name uses ----------------------------------------------------

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.used_names.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        # Mark the base name as used so we don't flag a module import as unused
        # when only attributes are accessed.
        if isinstance(node.value, ast.Name):
            self.used_names.add(node.value.id)
        self.generic_visit(node)

    # -- assignments --------------------------------------------------

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.global_assigns.setdefault(target.id, node.lineno)
        self.generic_visit(node)

    # -- control flow -------------------------------------------------

    def visit_If(self, node: ast.If) -> None:
        self._check_always_true_cond(node)
        self.generic_visit(node)

    # -- the actual checks -------------------------------------------

    def _check_function(self, node: ast.FunctionDef) -> None:
        # Bare except: / broad except Exception
        for child in ast.walk(node):
            if isinstance(child, ast.ExceptHandler):
                if child.type is None:
                    self.findings.append(self._mk(
                        rule_id="STATIC-BARE-EXCEPT",
                        title="Bare except clause",
                        description="A bare 'except:' catches every exception including SystemExit, "
                                    "KeyboardInterrupt and MemoryError, masking real errors.",
                        line=child.lineno,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        cwe="CWE-396",
                        remediation="Catch specific exceptions, e.g. 'except ValueError:'.",
                        explanation="Bare excepts make bugs invisible and can swallow KeyboardInterrupt.",
                    ))
                elif isinstance(child.type, ast.Name) and child.type.id == "Exception":
                    # Informational, not necessarily wrong.
                    self.findings.append(self._mk(
                        rule_id="STATIC-BROAD-EXCEPT",
                        title="Broad 'except Exception'",
                        description="Catching Exception broadly can mask unexpected errors. "
                                    "Catch only what you expect.",
                        line=child.lineno,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-396",
                        remediation="Narrow the except clause or re-raise after logging.",
                        explanation="Overly broad exception handling hides programming errors.",
                    ))
        # Unreachable code after return inside the same function body.
        self._check_unreachable(node)

    def _check_unreachable(self, node: ast.FunctionDef) -> None:
        body = node.body
        for i, stmt in enumerate(body[:-1]):
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                # Anything after this in the same block is unreachable.
                next_stmt = body[i + 1]
                self.findings.append(self._mk(
                    rule_id="STATIC-UNREACHABLE-CODE",
                    title="Unreachable code",
                    description=f"Statement after {type(stmt).__name__} on line {stmt.lineno} "
                                "is never executed.",
                    line=next_stmt.lineno,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    cwe="CWE-561",
                    remediation="Remove the unreachable code or fix the control flow.",
                    explanation="Code following an unconditional return/raise/break/continue is dead.",
                ))
                break

    def _check_always_true_cond(self, node: ast.If) -> None:
        cond = node.test
        # `if True:` / `if False:`
        if isinstance(cond, ast.Constant) and isinstance(cond.value, bool):
            self.findings.append(self._mk(
                rule_id="STATIC-CONSTANT-CONDITION",
                title="Constant condition",
                description=f"'if {cond.value}:' always evaluates to {'true' if cond.value else 'false'}.",
                line=node.lineno,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cwe="CWE-570",
                remediation="Remove the conditional or replace with a real predicate.",
                explanation="Constant conditions indicate leftover debugging code or logic errors.",
            ))

    # -- finalization -------------------------------------------------

    def finalize(self) -> List[Finding]:
        # Unused imports. `__init__.py` files are the conventional re-export
        # point of a package (e.g. `from darkscan.models import Finding` is
        # part of the public API even when the module itself never uses the
        # name), so they are exempt from this check.
        if self.path.name != "__init__.py":
            for name, line in self.imported_names.items():
                if name not in self.used_names and name not in self.defined_names:
                    self.findings.append(self._mk(
                        rule_id="STATIC-UNUSED-IMPORT",
                        title="Unused import",
                        description=f"Import '{name}' is never referenced in this module.",
                        line=line,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-563",
                        remediation=f"Remove the import of '{name}' or use it.",
                        explanation="Unused imports inflate the module namespace and slow import time.",
                    ))
        return self.findings

    # -- helper -------------------------------------------------------

    def _mk(self, *, title, description, line, severity, confidence, cwe="", owasp="",
            remediation="", explanation="", rule_id="") -> Finding:
        rel = self.path
        try:
            rel = self.path.relative_to(self.root)
        except ValueError:
            pass
        return Finding(
            title=title,
            description=description,
            file_path=str(rel),
            line_number=line,
            code_snippet=snippet_from_lines(self.lines, line),
            severity=severity,
            confidence=confidence,
            scanner="static_analysis",
            category="bug",
            rule_id=rule_id,
            cwe=cwe,
            owasp=owasp,
            technical_explanation=explanation,
            remediation=remediation,
            language="python",
        )


def _analyze_python(path: Path, text: str, root: Path) -> List[Finding]:
    lines = text.splitlines()
    findings: List[Finding] = []

    # Syntax errors first
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        rel = _rel(path, root)
        findings.append(Finding(
            title="Syntax error",
            description=f"Python parser error: {exc.msg}",
            file_path=str(rel),
            line_number=exc.lineno or 1,
            code_snippet=snippet_from_lines(lines, exc.lineno or 1),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            scanner="static_analysis",
            category="bug",
            rule_id="STATIC-SYNTAX-ERROR",
            cwe="",
            technical_explanation="The file cannot be parsed as valid Python.",
            remediation="Fix the syntax error before continuing.",
            language="python",
        ))
        return findings

    visitor = _StaticVisitor(path, root, lines)
    visitor.visit(tree)
    findings.extend(visitor.finalize())

    # Indentation / tab/space mix issues via tokenize
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.ERRORTOKEN and tok.string.strip():
                findings.append(Finding(
                    title="Tokenization error",
                    description=f"Unexpected token {tok.string!r} at column {tok.start[1]}.",
                    file_path=str(_rel(path, root)),
                    line_number=tok.start[0],
                    code_snippet=snippet_from_lines(lines, tok.start[0]),
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    scanner="static_analysis",
                    category="bug",
                    rule_id="STATIC-TOKENIZE-ERROR",
                    remediation="Check for inconsistent tabs/spaces or stray characters.",
                    language="python",
                ))
                break
    except (tokenize.TokenizeError, IndentationError):
        # Already reported as syntax error above in many cases.
        pass

    return findings


def _rel(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        return path
