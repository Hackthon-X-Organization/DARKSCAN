"""AST-based taint analysis for Python (additive security layer).

This module adds source-to-sink data-flow analysis for Python on top of the
existing regex engines. It does NOT replace them; the scan pipeline runs it
as an additional engine (``taint_analysis``, enabled for standard/deep).

Implemented analysis steps
--------------------------
1. Source identification — untrusted input APIs (Flask/Django request data,
   ``input()``, ``sys.argv``, ``os.environ`` as a weak source).
2. Sink identification — dangerous operations (SQL execute, shell execution,
   eval/exec, pickle/yaml deserialization, file open, outbound HTTP,
   redirects).
3. Data-flow tracking — assignment-level taint propagation inside a function
   (f-strings, concatenation, ``str.format``, simple re-assignment chains).
4. Variable assignment tracking — a variable keeps taint until reassigned
   from a clean expression.
5. Sanitizer recognition — conversions and escaping helpers clear taint for
   the sink families they actually protect.
6. Basic interprocedural analysis — parameters that reach a sink inside a
   function are correlated with call sites that pass tainted arguments
   (confidence MEDIUM for these cross-boundary flows).

Confidence policy
-----------------
- HIGH  : taint originates in the same function and reaches the sink through
  at most two propagation steps.
- MEDIUM: longer chains, weak sources (os.environ) or interprocedural flows.

Nothing is reported when the flow is sanitized, parameterized or unknown.
Parameterized SQL calls and list-argument subprocess calls (without
``shell=True``) are recognized as safe patterns and never reported.

This is deliberately a per-module analysis; it does not claim cross-file or
alias-aware precision. Findings describe exactly what was traced.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from darkscan.config import Settings
from darkscan.models import Confidence, Finding, Severity
from darkscan.scanner.owasp_mapper import categorize
from darkscan.utils.helpers import get_file_language, read_text_safely, snippet_from_lines
from darkscan.utils.logger import get_logger

log = get_logger()

# Optional per-file progress hook: on_file(path, status) with status in
# {"ok", "skipped", "failed"}. Passed by the scan pipeline.
FileHook = Optional[Callable[[Path, str], None]]

SCANNER_NAME = "taint_analysis"


# ---------------------------------------------------------------------------
# Source / sink / sanitizer tables
# ---------------------------------------------------------------------------

# Callables that return attacker-controlled data, keyed by canonical module.
SOURCE_MODULES = {"flask.request", "django.http.request"}

SOURCE_METHOD_CHAINS = (
    # request.args.get / request.form.get / ... chains
    ("args", "get"),
    ("args", "getlist"),
    ("form", "get"),
    ("form", "getlist"),
    ("values", "get"),
    ("cookies", "get"),
    ("headers", "get"),
)

# (matcher, cwe, owasp_key, title, severity, description, remediation)
_SINKS = [
    {
        "name": "sql_execute",
        "attrs": {"execute", "executemany", "executescript"},
        "funcs": {("sqlite3", "execute")},
        "cwe": "CWE-89",
        "owasp": "A03",
        "title": "SQL query built from untrusted input (taint flow)",
        "severity": Severity.HIGH,
        "description": "A database call receives a string that originates from untrusted input.",
        "remediation": "Use parameterized queries and never build SQL from user input.",
    },
    {
        "name": "command_injection",
        "attrs": set(),
        "funcs": {("os", "system"), ("os", "popen"), ("os", "execl"), ("os", "execv"),
                  ("subprocess", "run"), ("subprocess", "call"), ("subprocess", "Popen"),
                  ("subprocess", "check_output"), ("subprocess", "check_call")},
        "cwe": "CWE-78",
        "owasp": "A03",
        "title": "Shell command built from untrusted input (taint flow)",
        "severity": Severity.CRITICAL,
        "description": "A process is spawned with a command string that originates from untrusted input.",
        "remediation": "Pass an argument list with shell=False, or strictly validate/quote the input (shlex.quote).",
    },
    {
        "name": "code_eval",
        "attrs": set(),
        "funcs": {("builtins", "eval"), ("builtins", "exec")},
        "cwe": "CWE-95",
        "owasp": "A03",
        "title": "Arbitrary code execution from untrusted input (taint flow)",
        "severity": Severity.CRITICAL,
        "description": "eval/exec receives data that originates from untrusted input.",
        "remediation": "Never evaluate untrusted input. Parse with ast.literal_eval or a safe parser.",
    },
    {
        "name": "deserialization",
        # NOTE: no generic "loads" attribute match. JSON's json.loads() is a
        # DATA-ONLY parser and is not a deserialization sink (CWE-502 is about
        # object-instantiating loaders such as pickle/marshal and unsafe YAML
        # loaders). Matching any ".loads(...)" call produced false positives
        # on json.loads (see self-scan finding TAINT-DESERIALIZATION on
        # tests/test_enrichment.py). Module-qualified funcs below cover both
        # "import pickle" and "from pickle import loads" styles via import
        # tracking.
        "attrs": set(),
        "funcs": {("pickle", "loads"), ("pickle", "load"),
                  ("yaml", "load"), ("yaml", "unsafe_load"), ("yaml", "full_load"),
                  ("dill", "loads"), ("marshal", "loads")},
        "cwe": "CWE-502",
        "owasp": "A08",
        "title": "Deserialization of untrusted input (taint flow)",
        "severity": Severity.CRITICAL,
        "description": "A deserialization call receives data that originates from untrusted input.",
        "remediation": "Use JSON or another data-only format; restrict loaders (yaml.safe_load); never unpickle untrusted data.",
    },
    {
        "name": "path_traversal",
        "attrs": set(),
        "funcs": {("builtins", "open"), ("os", "remove"), ("os", "unlink"),
                  ("shutil", "rmtree"), ("shutil", "copy")},
        "cwe": "CWE-22",
        "owasp": "A01",
        "title": "File operation with untrusted path (taint flow)",
        "severity": Severity.HIGH,
        "description": "A file operation uses a path that originates from untrusted input.",
        "remediation": "Normalize the path (os.path.realpath) and verify it stays within an allowed root directory.",
    },
    {
        "name": "ssrf",
        "attrs": {"request"},
        "funcs": {("requests", "get"), ("requests", "post"), ("requests", "put"),
                  ("requests", "delete"), ("requests", "head"), ("requests", "request"),
                  ("urllib.request", "urlopen")},
        "cwe": "CWE-918",
        "owasp": "A10",
        "title": "Outbound request with untrusted URL (taint flow)",
        "severity": Severity.HIGH,
        "description": "An HTTP request uses a URL that originates from untrusted input; an attacker "
                       "may reach internal services (SSRF).",
        "remediation": "Validate the URL against an allow-list of schemes and hosts before making the request.",
    },
    {
        "name": "open_redirect",
        "attrs": {"redirect"},
        "funcs": {("flask", "redirect")},
        "cwe": "CWE-601",
        "owasp": "A01",
        "title": "Open redirect with untrusted target (taint flow)",
        "severity": Severity.MEDIUM,
        "description": "A redirect target originates from untrusted input.",
        "remediation": "Validate the redirect target against a local allow-list before redirecting.",
    },
]

# (canonical module, symbol) -> set of sink families it sanitizes.
SANITIZER_FUNCS: Dict[Tuple[str, str], Set[str]] = {
    ("builtins", "int"): {"sql_execute", "path_traversal", "open_redirect", "command_injection"},
    ("builtins", "float"): {"sql_execute", "path_traversal", "open_redirect", "command_injection"},
    ("builtins", "bool"): {"sql_execute", "path_traversal", "open_redirect", "command_injection"},
    ("ast", "literal_eval"): {"sql_execute", "command_injection", "code_eval",
                              "deserialization", "path_traversal"},
    ("shlex", "quote"): {"command_injection"},
    ("shlex", "split"): {"command_injection"},
    ("werkzeug.utils", "secure_filename"): {"path_traversal"},
    ("os.path", "basename"): {"path_traversal"},
    ("os.path", "realpath"): {"path_traversal"},
    ("os.path", "abspath"): {"path_traversal"},
    ("urllib.parse", "quote"): {"sql_execute", "path_traversal"},
}

# Local names that map to a sanitizer even without resolvable modules,
# e.g. `from shlex import quote`.
LOCAL_SANITIZER_NAMES = {sym for (_m, sym) in SANITIZER_FUNCS} | {"int", "float", "bool"}

WEAK_SOURCES = {"os.environ"}


# ---------------------------------------------------------------------------
# Engine entry point
# ---------------------------------------------------------------------------


def analyze(files: List[Path], root: Path, settings: Settings,
            on_file: FileHook = None) -> List[Finding]:
    findings: List[Finding] = []
    # ---- Pass 1 (additive in v1.1): build the cross-file summary registry.
    # For every Python module we record which functions RETURN tainted data
    # (source-derived) and which parameter positions reach a dangerous sink.
    # Pass 2 then flags cross-function and cross-file flows into sinks with
    # MEDIUM confidence (position-based matching, honestly labeled).
    registry: Dict[Tuple[str, str], dict] = {}
    python_files: List[Tuple[Path, str]] = []
    for path in files:
        if get_file_language(path) != "python":
            continue
        text = read_text_safely(path, max_bytes=settings.max_file_size_mb * 1024 * 1024)
        if text is None:
            if on_file:
                on_file(path, "skipped")
            continue
        python_files.append((path, text))

    if len(python_files) <= _MAX_REGISTRY_FILES:
        for path, text in python_files:
            try:
                _collect_summaries(path, text, root, registry)
            except Exception as exc:
                log.debug("taint_analysis: summary pass failed for %s: %s", path, exc)
        if len(registry) > _MAX_REGISTRY_FUNCTIONS:
            registry.clear()  # oversized projects: keep single-module behavior

    # ---- Pass 2: existing per-module analysis with the registry available.
    for path, text in python_files:
        try:
            findings.extend(_analyze_module(path, text, root, registry=registry))
        except Exception as exc:  # a single broken file must not kill the scan
            log.warning("taint_analysis: failed to analyze %s: %s", path, exc)
            if on_file:
                on_file(path, "failed")
            continue
        if on_file:
            on_file(path, "ok")
    return findings


# Cross-file registry safety caps (additive in v1.1).
_MAX_REGISTRY_FILES = 800
_MAX_REGISTRY_FUNCTIONS = 5000


def _module_key(path: Path, root: Path) -> str:
    """Dotted module name for a file under the project root (best effort)."""
    try:
        rel = path.resolve().relative_to(root)
    except (ValueError, OSError):
        return path.stem
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else path.stem


def _collect_summaries(path: Path, text: str, root: Path, registry: Dict[Tuple[str, str], dict]) -> None:
    """Populate the cross-file registry with per-function summaries."""
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return
    mod_key = _module_key(path, root)
    analyzer = _ModuleAnalyzer(path, root, text.splitlines())
    analyzer.collect_imports(tree)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if len(registry) >= _MAX_REGISTRY_FUNCTIONS:
            return
        try:
            returns_tainted = _returns_tainted(node, analyzer)
            param_sinks = analyzer.collect_param_flows(node)
        except Exception:
            continue
        registry[(mod_key, node.name)] = {
            "module": mod_key,
            "name": node.name,
            "returns_tainted": returns_tainted,
            "param_sinks": param_sinks,
            "file": str(path),
        }


def _returns_tainted(func: ast.FunctionDef, analyzer: _ModuleAnalyzer) -> bool:
    """True when any return statement of ``func`` evaluates tainted data."""
    tainted: Dict[str, Tuple[str, int, int]] = {}
    for arg in func.args.args:
        tainted.pop(arg.arg, None)  # parameters are NOT treated as sources
    for node in ast.walk(func):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if not isinstance(target, ast.Name):
                continue
            value = node.value if node.value is not None else ast.Constant(value=None)
            if analyzer._is_sanitizer_call(value):
                tainted.pop(target.id, None)
                continue
            taint = analyzer.taint_of_expr(value, tainted)
            if taint:
                label, line, steps = taint
                tainted[target.id] = (label, line, steps + 1)
            else:
                tainted.pop(target.id, None)
        elif isinstance(node, ast.Return):
            if node.value is None:
                continue
            t = analyzer.taint_of_expr(node.value, tainted)
            if t:
                return True
    return False


# ---------------------------------------------------------------------------
# Per-module analysis
# ---------------------------------------------------------------------------


class _ModuleAnalyzer:
    def __init__(self, path: Path, root: Path, lines: List[str],
                 registry: Optional[Dict[Tuple[str, str], dict]] = None) -> None:
        self.path = path
        self.root = root
        self.lines = lines
        self.findings: List[Finding] = []
        # local name -> canonical (module, symbol) for import resolution
        self.imports: Dict[str, Tuple[str, str]] = {}
        # Cross-file function summary registry (additive in v1.1)
        self.registry = registry or {}
        self.module_key = _module_key(path, root)

    # -- cross-file registry -----------------------------------------

    def _lookup_summary(self, node: ast.Call, include_local: bool = False) -> Optional[dict]:
        """Resolve a call to a registry entry (imports first, then local).

        ``include_local=True`` also matches functions defined in the CURRENT
        module — used by the return-flow check, where the summary provides
        cross-FUNCTION information the precise pass does not compute.
        """
        if not self.registry:
            return None
        mod, sym = self._resolve_call(node)
        entry = self.registry.get((mod, sym))
        if entry is None and isinstance(node.func, ast.Name):
            entry = self.registry.get((self.module_key, node.func.id))
        if entry is None:
            return None
        if entry.get("file") == str(self.path) and not include_local:
            return None  # intra-module param flows are handled by the precise pass
        return entry

    def _cross_returns_taint(self, node: ast.expr) -> Optional[str]:
        if isinstance(node, ast.Call):
            entry = self._lookup_summary(node, include_local=True)
            if entry and entry.get("returns_tainted"):
                if entry.get("file") == str(self.path):
                    return f"cross-function: {entry['name']}() returns untrusted data"
                return f"cross-file: {entry['module']}.{entry['name']}() returns untrusted data"
        return None

    # -- import resolution -------------------------------------------

    def collect_imports(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    # `import os.path` -> local "os", module "os"
                    self.imports[local] = (alias.name, alias.name.split(".")[-1])
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    self.imports[local] = (node.module, alias.name)

    def _resolve_call(self, node: ast.Call) -> Tuple[str, str]:
        """Resolve a call node to a canonical (module, symbol) when possible.
        Falls back to ("builtins", name) for plain names and ("", attr) for
        method calls on unknown objects."""
        func = node.func
        if isinstance(func, ast.Name):
            return self.imports.get(func.id, ("builtins", func.id))
        if isinstance(func, ast.Attribute):
            base = func.value
            if isinstance(base, ast.Name):
                mod, base_sym = self.imports.get(base.id, (base.id, base.id))
                # os.path.join(...) -> base os.path -> module "os.path"
                if mod == "os" and base_sym == "path":
                    return ("os.path", func.attr)
                if mod == "urllib" and base_sym == "parse":
                    return ("urllib.parse", func.attr)
                return (mod, func.attr)
            return ("", func.attr)
        return ("", "")

    # -- taint core ---------------------------------------------------

    def is_source_call(self, node: ast.expr) -> Optional[Tuple[str, bool]]:
        """Return (source_label, is_weak) when the expression reads untrusted input."""
        if isinstance(node, ast.Call):
            mod, sym = self._resolve_call(node)
            if f"{mod}.{sym}" in SOURCE_MODULES or (mod == "flask" and sym == "request"):
                return ("flask.request", False)
            if isinstance(node.func, ast.Attribute):
                method = node.func.attr
                base = node.func.value
                if isinstance(base, ast.Attribute):
                    for a, b in SOURCE_METHOD_CHAINS:
                        if base.attr == a and method == b:
                            return (f"request.{a}.{b}()", False)
                    if base.attr in ("json", "data", "body"):
                        inner = self.is_source_call(base)
                        if inner:
                            return (f"request.{base.attr}", False)
        if isinstance(node, ast.Attribute):
            if node.attr in ("args", "form", "values", "cookies", "headers", "json", "data", "body"):
                base = node.value
                if isinstance(base, ast.Name) and base.id in ("request", "req"):
                    return (f"request.{node.attr}", False)
            if node.attr == "argv":
                if isinstance(node.value, ast.Name) and node.value.id == "sys":
                    return ("sys.argv", False)
            if node.attr == "environ":
                if isinstance(node.value, ast.Name) and node.value.id == "os":
                    return ("os.environ", True)
        if isinstance(node, ast.Subscript):
            # request.args["q"] / os.environ["X"] / sys.argv[1]
            return self.is_source_call(node.value)
        if isinstance(node, ast.Name) and node.id == "input":
            return ("input()", False)
        return None

    def taint_of_expr(self, node: ast.expr, tainted: Dict[str, Tuple[str, int, int]],
                      steps: int = 0) -> Optional[Tuple[str, int, int]]:
        """Return (source_label, origin_line, steps) if the expression is tainted."""
        if steps > 8:  # give up on very deep expression trees
            return None
        src = self.is_source_call(node)
        if src:
            label, weak = src
            return (label, getattr(node, "lineno", 0), 1 if weak else 0)
        # Cross-function / cross-file: a call to a project function that
        # RETURNS source-derived data is itself a taint source (additive in
        # v1.1).  Reported with the 'cross-file' label; confidence stays
        # MEDIUM because the callee analysis is summary-based.
        cross = self._cross_returns_taint(node)
        if cross:
            return (cross, getattr(node, "lineno", 0), 2)
        if isinstance(node, ast.Name):
            return tainted.get(node.id)
        if isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.JoinedStr):  # f-string
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    t = self.taint_of_expr(value.value, tainted, steps + 1)
                    if t:
                        return t
            return None
        if isinstance(node, ast.FormattedValue):
            return self.taint_of_expr(node.value, tainted, steps + 1)
        if isinstance(node, ast.BinOp):
            left = self.taint_of_expr(node.left, tainted, steps + 1)
            if left:
                return left
            return self.taint_of_expr(node.right, tainted, steps + 1)
        if isinstance(node, ast.Call):
            mod, sym = self._resolve_call(node)
            # sanitizers clear taint (canonical or local-name match)
            if (mod, sym) in SANITIZER_FUNCS or (mod == "builtins" and sym in ("int", "float", "bool")) \
                    or (mod == "" and sym in LOCAL_SANITIZER_NAMES):
                return None
            # str.format / f-string equivalent
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                for arg in node.args:
                    t = self.taint_of_expr(arg, tainted, steps + 1)
                    if t:
                        return t
                for kw in node.keywords:
                    t = self.taint_of_expr(kw.value, tainted, steps + 1)
                    if t:
                        return t
                return None
            # method call on tainted data keeps taint: tainted.strip(), etc.
            if isinstance(node.func, ast.Attribute):
                base_t = self.taint_of_expr(node.func.value, tainted, steps + 1)
                if base_t:
                    label, line, st = base_t
                    return (label, line, st + 1)
            # wrapper functions: taint passes through the first tainted arg
            for arg in node.args:
                t = self.taint_of_expr(arg, tainted, steps + 1)
                if t:
                    label, line, st = t
                    return (label, line, st + 1)
            return None
        if isinstance(node, ast.IfExp):
            return (self.taint_of_expr(node.body, tainted, steps + 1)
                    or self.taint_of_expr(node.orelse, tainted, steps + 1))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                t = self.taint_of_expr(elt, tainted, steps + 1)
                if t:
                    return t
            return None
        if isinstance(node, ast.Dict):
            for v in node.values:
                t = self.taint_of_expr(v, tainted, steps + 1)
                if t:
                    return t
            return None
        if isinstance(node, ast.Starred):
            return self.taint_of_expr(node.value, tainted, steps + 1)
        return None

    def _is_sanitizer_call(self, node: ast.expr) -> bool:
        if isinstance(node, ast.Call):
            mod, sym = self._resolve_call(node)
            if (mod, sym) in SANITIZER_FUNCS:
                return True
            if mod == "builtins" and sym in ("int", "float", "bool"):
                return True
            if mod == "" and sym in LOCAL_SANITIZER_NAMES:
                return True
        return False

    def _parameterized_query(self, node: ast.Call) -> bool:
        """True when a cursor.execute-like call passes parameters separately
        and the query string itself is constant (no interpolation)."""
        if len(node.args) >= 2:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                if "{" not in first.value and "%" not in first.value and "+" not in first.value:
                    return True
        return False

    def _match_sink(self, node: ast.Call) -> Optional[dict]:
        mod, sym = self._resolve_call(node)
        attr_name = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        for sink in _SINKS:
            if attr_name and attr_name in sink["attrs"]:
                return sink
            if (mod, sym) in sink["funcs"]:
                return sink
            if mod == "" and sym and (("", sym) in {(m, s) for (m, s) in sink["funcs"]}):
                return sink
        return None

    # -- sink checking --------------------------------------------------

    def check_sink_call(self, node: ast.Call, tainted: Dict[str, Tuple[str, int, int]],
                        scope: str, min_steps: int = 0) -> None:
        sink = self._match_sink(node)
        if not sink:
            return
        if sink["name"] == "sql_execute" and self._parameterized_query(node):
            return  # parameterized -> safe pattern
        if sink["name"] == "command_injection":
            # list of arguments without shell=True is the safe pattern
            if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                shell_kw = [kw for kw in node.keywords if kw.arg == "shell"]
                if not shell_kw or not self._const_true(shell_kw[0].value):
                    return

        taint: Optional[Tuple[str, int, int]] = None
        candidates: List[ast.expr] = list(node.args) + [kw.value for kw in node.keywords]
        for arg in candidates:
            if self._is_sanitizer_call(arg):
                continue
            t = self.taint_of_expr(arg, tainted)
            if t:
                taint = t
                break
        if not taint:
            return

        label, origin_line, steps = taint
        if steps < min_steps:
            return
        confidence = Confidence.HIGH if steps <= 2 else Confidence.MEDIUM
        if label in WEAK_SOURCES:
            confidence = Confidence.MEDIUM
        if scope == "interprocedural":
            confidence = Confidence.MEDIUM
        self.findings.append(self._mk_finding(node, sink, label, origin_line, confidence, scope))

    def _const_true(self, node: ast.expr) -> bool:
        return isinstance(node, ast.Constant) and node.value is True

    def _mk_finding(self, node: ast.Call, sink: dict, label: str, origin_line: int,
                    confidence: Confidence, scope: str) -> Finding:
        line = getattr(node, "lineno", 0) or 1
        flow = (
            f"Data flow: untrusted source '{label}'"
            + (f" (line {origin_line})" if origin_line else "")
            + f" -> reaches '{sink['name']}' sink at line {line} "
            + ("(interprocedural flow)." if scope == "interprocedural" else "(same-function flow).")
        )
        return Finding(
            title=sink["title"],
            description=sink["description"] + " The AST-based taint analysis traced this flow.",
            file_path=str(_rel(self.path, self.root)),
            line_number=line,
            code_snippet=snippet_from_lines(self.lines, line),
            severity=sink["severity"],
            confidence=confidence,
            scanner=SCANNER_NAME,
            category="security",
            rule_id="TAINT-" + sink["name"].upper().replace("_", "-"),
            cwe=sink["cwe"],
            owasp=categorize(sink["owasp"]) if sink["owasp"] else "",
            technical_explanation=flow + " Detection method: Python AST taint analysis (source-to-sink).",
            remediation=sink["remediation"],
            references=_refs(sink["cwe"]),
            language="python",
        )

    # -- function bodies --------------------------------------------------

    def analyze_function(self, func: ast.FunctionDef) -> None:
        """Walk one function body with an assignment-level taint table."""
        tainted: Dict[str, Tuple[str, int, int]] = {}
        # Parameters are unknown values — not automatically tainted (that would
        # flood the report). Only explicit untrusted sources taint variables.
        for node in ast.walk(func):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                target = node.targets[0] if isinstance(node, ast.Assign) else node.target
                if not isinstance(target, ast.Name):
                    continue
                value = node.value if node.value is not None else ast.Constant(value=None)
                if self._is_sanitizer_call(value):
                    tainted.pop(target.id, None)
                    continue
                taint = self.taint_of_expr(value, tainted)
                if taint:
                    label, line, steps = taint
                    tainted[target.id] = (label, line, steps + 1)
                else:
                    tainted.pop(target.id, None)
                continue
            if isinstance(node, ast.Call):
                self.check_sink_call(node, tainted, "inline")

    def collect_param_flows(self, func: ast.FunctionDef) -> Dict[int, dict]:
        """First pass: which parameter positions reach a dangerous sink inside
        this function. Used for the basic interprocedural check."""
        flows: Dict[int, dict] = {}
        tainted: Dict[str, Tuple[str, int, int]] = {}
        for arg in func.args.args:
            tainted[arg.arg] = (f"parameter '{arg.arg}'", func.lineno, 0)
        for node in ast.walk(func):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                target = node.targets[0] if isinstance(node, ast.Assign) else node.target
                if not isinstance(target, ast.Name):
                    continue
                value = node.value if node.value is not None else ast.Constant(value=None)
                if self._is_sanitizer_call(value):
                    tainted.pop(target.id, None)
                    continue
                taint = self.taint_of_expr(value, tainted)
                if taint:
                    label, line, steps = taint
                    tainted[target.id] = (label, line, steps + 1)
                else:
                    tainted.pop(target.id, None)
                continue
            if isinstance(node, ast.Call):
                sink = self._match_sink(node)
                if not sink:
                    continue
                if sink["name"] == "sql_execute" and self._parameterized_query(node):
                    continue
                if sink["name"] == "command_injection":
                    if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
                        shell_kw = [kw for kw in node.keywords if kw.arg == "shell"]
                        if not shell_kw or not self._const_true(shell_kw[0].value):
                            continue
                for i, arg in enumerate(list(node.args) + [kw.value for kw in node.keywords]):
                    if self._is_sanitizer_call(arg):
                        continue
                    t = self.taint_of_expr(arg, tainted)
                    if t and t[0].startswith("parameter"):
                        flows.setdefault(i, sink)
        return flows


def _analyze_module(path: Path, text: str, root: Path,
                    registry: Optional[Dict[Tuple[str, str], dict]] = None) -> List[Finding]:
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return []  # static_analysis already reports the syntax error

    analyzer = _ModuleAnalyzer(path, root, lines, registry=registry)
    analyzer.collect_imports(tree)

    # Collect function-level param->sink flows for interprocedural matching.
    param_flows: Dict[str, Dict[int, dict]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            try:
                flows = analyzer.collect_param_flows(node)
            except Exception as exc:
                log.debug("taint_analysis: param-flow pass skipped for %r: %s", node.name, exc)
                flows = {}
            if flows:
                param_flows[node.name] = flows

    # Per-function inline analysis.
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            try:
                analyzer.analyze_function(node)
            except Exception as exc:
                log.debug("taint_analysis: function body skipped in %s: %s", path, exc)

    # Interprocedural: calls to local functions with tainted arguments where
    # the callee's parameter reaches a sink. Matched by argument position.
    if param_flows:
        module_tainted: Dict[str, Tuple[str, int, int]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and node.targets and isinstance(node.targets[0], ast.Name):
                taint = analyzer.taint_of_expr(node.value, module_tainted)
                if taint:
                    label, line, steps = taint
                    module_tainted[node.targets[0].id] = (label, line, steps + 1)
                else:
                    module_tainted.pop(node.targets[0].id, None)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                flows = param_flows.get(node.func.id)
                if not flows:
                    continue
                for i, arg in enumerate(node.args):
                    sink = flows.get(i)
                    if not sink:
                        continue
                    if analyzer._is_sanitizer_call(arg):
                        continue
                    t = analyzer.taint_of_expr(arg, module_tainted)
                    if not t:
                        src = analyzer.is_source_call(arg)
                        if src:
                            t = (src[0], getattr(arg, "lineno", 0), 1)
                    if t:
                        label, origin_line, _steps = t
                        analyzer.findings.append(analyzer._mk_finding(
                            node, sink, label, origin_line, Confidence.MEDIUM, "interprocedural"
                        ))

    # Cross-file interprocedural (additive in v1.1): calls to functions from
    # OTHER project modules whose parameter position reaches a sink.  When a
    # tainted value (or a direct source call) is passed there, report a
    # MEDIUM-confidence cross-file flow.  Position-based matching is a
    # documented limitation, never presented as a full call-graph analysis.
    if registry:
        module_tainted: Dict[str, Tuple[str, int, int]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and node.targets and isinstance(node.targets[0], ast.Name):
                taint = analyzer.taint_of_expr(node.value, module_tainted)
                if taint:
                    label, line, steps = taint
                    module_tainted[node.targets[0].id] = (label, line, steps + 1)
                else:
                    module_tainted.pop(node.targets[0].id, None)
            if isinstance(node, ast.Call):
                entry = analyzer._lookup_summary(node)
                if not entry:
                    continue
                param_sinks = entry.get("param_sinks") or {}
                for i, arg in enumerate(list(node.args) + [kw.value for kw in node.keywords]):
                    sink = param_sinks.get(i)
                    if not sink:
                        continue
                    if analyzer._is_sanitizer_call(arg):
                        continue
                    t = analyzer.taint_of_expr(arg, module_tainted)
                    if not t:
                        src = analyzer.is_source_call(arg)
                        if src:
                            t = (src[0], getattr(arg, "lineno", 0), 1)
                    if t:
                        label, origin_line, _steps = t
                        analyzer.findings.append(analyzer._mk_finding(
                            node, sink, f"cross-file flow into {entry['module']}.{entry['name']}()",
                            origin_line, Confidence.MEDIUM, "cross-file"
                        ))
    return analyzer.findings


def _rel(path: Path, root: Path) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        return path


def _refs(cwe: str) -> List[str]:
    if not cwe:
        return []
    num = cwe.replace("CWE-", "")
    return [f"https://cwe.mitre.org/data/definitions/{num}.html"]
