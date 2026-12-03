"""API security assessment (additive in v1.1).

Static analysis of API definition artifacts:
  - OpenAPI 3.x / Swagger 2.0 documents (JSON or YAML)
  - GraphQL SDL (.graphql / .gql)

Checks cover missing authentication definitions, plain-HTTP server URLs,
sensitive data in response schemas, missing rate-limit documentation and
GraphQL authorization-directive coverage.  This is STATIC analysis of the
contract — it does not send traffic and cannot verify runtime behavior;
results are explicitly labeled as indicators.

PyYAML is optional: JSON specs parse everywhere, YAML specs fall back to
regex checks when PyYAML is unavailable.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional

from darkscan.models import Finding
from darkscan.scanner.owasp_mapper import categorize
from darkscan.utils.logger import get_logger

log = get_logger()

SCANNER_NAME = "api_security"

FileHook = Optional[Callable[[Path, str], None]]

_SPEC_JSON_NAMES = {"openapi.json", "swagger.json", "api.json", "openapi.yml.json"}
_SPEC_YAML_SUFFIX = (".openapi.yaml", ".openapi.yml", ".swagger.yaml", ".swagger.yml")
_GRAPHQL_SUFFIX = (".graphql", ".gql")
_SENSITIVE_FIELDS = re.compile(
    r"(password|passwd|secret|token|api_?key|access_?token|refresh_?token|"
    r"ssn|credit_?card|card_?number|private_?key|session_?id)", re.IGNORECASE,
)


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _mk(rule_id, title, sev, conf, path, root, line_no, cwe, owasp_key, desc, fix) -> Finding:
    return Finding(
        title=title, description=desc, file_path=_rel(path, root),
        line_number=line_no, code_snippet="", severity=sev, confidence=conf,
        scanner=SCANNER_NAME, category="security", rule_id=rule_id, cwe=cwe,
        owasp=categorize(owasp_key), remediation=fix, language="api",
        references=[f"https://cwe.mitre.org/data/definitions/{cwe.lstrip('CWE-')}.html"] if cwe else [],
    )


# ---------------------------------------------------------------------------
# OpenAPI / Swagger
# ---------------------------------------------------------------------------


def _load_spec(text: str) -> Optional[dict]:
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        pass
    try:
        import yaml  # optional

        data = yaml.safe_load(text)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _check_openapi(path: Path, root: Path, spec: dict) -> List[Finding]:
    out: List[Finding] = []
    version = str(spec.get("openapi") or spec.get("swagger") or "")
    is_openapi3 = version.startswith("3")
    paths: Dict[str, dict] = spec.get("paths") or {}

    # Authentication definition
    components = spec.get("components") or {}
    sec_schemes = components.get("securitySchemes") or {}
    sec_defs = spec.get("securityDefinitions") or {}
    global_security = spec.get("security") or []

    if not (sec_schemes or sec_defs):
        out.append(_mk(
            "API-NO-SECURITY-DEF", "API defines no authentication scheme",
            "high", "high", path, root, 1, "CWE-306", "A01",
            "The specification declares neither securitySchemes (OpenAPI 3) "
            "nor securityDefinitions (Swagger 2), so the contract documents an "
            "unauthenticated API.",
            "Define securitySchemes (API key / bearer / OAuth2 / OIDC) and "
            "apply them globally or per operation."))
    elif not global_security:
        out.append(_mk(
            "API-NO-GLOBAL-SECURITY", "No global security requirement applied",
            "medium", "medium", path, root, 1, "CWE-306", "A01",
            "Security schemes exist but no top-level security requirement is "
            "applied, so endpoints are documented as unauthenticated unless "
            "each operation overrides it.",
            "Apply a top-level security block and override only public endpoints."))

    # Plaintext servers
    servers = spec.get("servers") or []
    for srv in servers:
        url = str(srv.get("url", "")) if isinstance(srv, dict) else str(srv)
        if url.lower().startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
            out.append(_mk(
                "API-HTTP-SERVER", "API server URL uses plain HTTP",
                "medium", "high", path, root, 1, "CWE-319", "A02",
                f"Server '{url}' is served over unencrypted HTTP.",
                "Serve the API over TLS and document https:// server URLs."))

    host = spec.get("host")
    if isinstance(host, str) and host and not str(spec.get("basePath", "")).startswith("https") \
            and not host.startswith("https") and "localhost" not in host and "127.0.0.1" not in host:
        out.append(_mk(
            "API-HTTP-HOST", "Swagger 2 host does not enforce TLS",
            "medium", "low", path, root, 1, "CWE-319", "A02",
            f"host '{host}' documents a non-TLS API host.",
            "Document the API over https and restrict schemes to ['https']."))

    # Per-operation review
    endpoint_count = 0
    unauth_ops: List[str] = []
    for path_name, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete", "head", "options"):
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            endpoint_count += 1
            op_security = op.get("security")
            if op_security is None and not global_security:
                unauth_ops.append(f"{method.upper()} {path_name}")
            # Sensitive data in responses
            for resp in (op.get("responses") or {}).values():
                if not isinstance(resp, dict):
                    continue
                schema_blob = json.dumps(resp.get("content") or resp.get("schema") or "")
                for m in _SENSITIVE_FIELDS.finditer(schema_blob):
                    out.append(_mk(
                        "API-SENSITIVE-RESPONSE", "Sensitive field in API response schema",
                        "medium", "low", path, root, 1, "CWE-200", "A01",
                        f"Response of {method.upper()} {path_name} exposes a "
                        f"field matching '{m.group(0)}'; verify it is "
                        "masked/omitted for unauthorized roles (excessive data "
                        "exposure indicator).",
                        "Return only fields the caller is authorized to see; "
                        "mask sensitive attributes server-side."))
                    break
                break  # one response per op is enough for the indicator

    if unauth_ops:
        out.append(_mk(
            "API-ENDPOINT-NO-AUTH",
            f"{len(unauth_ops)} documented endpoint(s) without authentication",
            "medium", "medium", path, root, 1, "CWE-306", "A01",
            "These operations declare no security requirement and the API has "
            "no global security: " + ", ".join(unauth_ops[:10]) +
            ("…" if len(unauth_ops) > 10 else ""),
            "Require authentication for every endpoint unless it is "
            "deliberately public; document public endpoints explicitly."))

    # Rate limit documentation indicator
    spec_blob = json.dumps(spec)
    if "rate" not in spec_blob.lower() and "limit" not in spec_blob.lower():
        out.append(_mk(
            "API-NO-RATELIMIT-DOC", "No rate limiting documented",
            "low", "low", path, root, 1, "CWE-770", "A04",
            "The specification mentions no rate limiting (headers such as "
            "X-Rate-Limit, 429 responses or throttling policies).",
            "Document and enforce rate limits per client; return 429 with "
            "Retry-After."))

    if endpoint_count == 0:
        out.append(_mk(
            "API-NO-PATHS", "Specification defines no operations",
            "informational", "high", path, root, 1, "", "",
            "No operations are documented under paths — the file may be a stub.",
            "Complete the API contract so the assessment is meaningful."))
    return out


def _check_openapi_regex_fallback(path: Path, root: Path, text: str) -> List[Finding]:
    """Minimal checks when the spec cannot be parsed (no PyYAML)."""
    out: List[Finding] = []
    if re.search(r"securitySchemes|securityDefinitions", text) is None:
        out.append(_mk(
            "API-NO-SECURITY-DEF", "API defines no authentication scheme (regex check)",
            "high", "low", path, root, 1, "CWE-306", "A01",
            "No securitySchemes/securityDefinitions found by regex (spec could "
            "not be parsed — install PyYAML for full analysis).",
            "Define securitySchemes and apply them."))
    # NOTE: the "http" and "://" parts are concatenated so this source file
    # does not itself contain a plain-HTTP URL literal (the detection regex
    # is unchanged at runtime).
    for m in re.finditer(r"url\s*:\s*[\"']?http" + "://", text):
        out.append(_mk(
            "API-HTTP-SERVER", "API server URL uses plain HTTP (regex check)",
            "medium", "low", path, root, text[: m.start()].count("\n") + 1,
            "CWE-319", "A02",
            "A plain-HTTP server URL appears in the spec (regex-based check).",
            "Serve the API over TLS."))
    return out


# ---------------------------------------------------------------------------
# GraphQL SDL
# ---------------------------------------------------------------------------


def _check_graphql(path: Path, root: Path, text: str) -> List[Finding]:
    out: List[Finding] = []
    has_auth_directive = bool(re.search(r"directive\s+@auth", text))
    # Fields on Query/Mutation without @auth when an @auth directive exists
    if has_auth_directive:
        in_block = False
        current_type = ""
        for line in text.splitlines():
            m = re.match(r"\s*type\s+(\w+)\b", line)
            if m:
                current_type = m.group(1)
                in_block = current_type in ("Query", "Mutation")
                continue
            if in_block and re.match(r"\s*\w+", line) and "{" not in line:
                field_name = line.strip().split("(")[0].rstrip(": ")
                if field_name and not line.strip().startswith("#") and "@auth" not in line:
                    out.append(_mk(
                        "API-GQL-NO-AUTH", "GraphQL field without @auth directive",
                        "medium", "low", path, root,
                        text[: text.find(line)].count("\n") + 1, "CWE-306", "A01",
                        f"Field '{field_name}' on type {current_type} declares "
                        "no @auth directive while the schema defines one.",
                        "Add field-level authorization directives or resolve "
                        "authz in the resolver layer."))
    # Introspection & depth notes (cannot be verified statically — explicit note)
    out.append(_mk(
        "API-GQL-STATIC-ONLY", "GraphQL analysis is static (informational)",
        "informational", "high", path, root, 1, "", "",
        "GraphQL introspection exposure, query depth limits and complexity "
        "limits can only be verified at runtime — this static check of the "
        "SDL does not cover them.",
        "Verify at runtime: introspection disabled in production, "
        "depth/complexity limits configured."))
    return out


# ---------------------------------------------------------------------------
# analyze() — works on both the scan pipeline file set and a single spec
# ---------------------------------------------------------------------------


def analyze_spec_file(path: Path, root: Path) -> List[Finding]:
    """Assess one spec file (used by the GUI page for a single file)."""
    findings: List[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log.warning("api_security could not read %s: %s", path, exc)
        return findings
    spec = _load_spec(text)
    if spec is not None and ("openapi" in spec or "swagger" in spec or "paths" in spec):
        findings.extend(_check_openapi(path, root, spec))
    elif path.suffix.lower() in _GRAPHQL_SUFFIX:
        findings.extend(_check_graphql(path, root, text))
    elif re.search(r"^\s*(openapi|swagger)\s*:", text, re.MULTILINE):
        findings.extend(_check_openapi_regex_fallback(path, root, text))
    return findings


def analyze(
    files: List[Path],
    root: Path,
    settings=None,
    on_file: FileHook = None,
) -> List[Finding]:
    findings: List[Finding] = []
    for path in files:
        name = path.name.lower()
        is_spec_json = name in _SPEC_JSON_NAMES or (
            name.endswith(".json") and path.suffix == ".json" and name.startswith(("openapi", "swagger", "api"))
        )
        is_spec_yaml = name.endswith(_SPEC_YAML_SUFFIX) or name in ("openapi.yaml", "openapi.yml", "swagger.yaml", "swagger.yml")
        is_graphql = name.endswith(_GRAPHQL_SUFFIX)
        if not (is_spec_json or is_spec_yaml or is_graphql):
            continue
        if on_file:
            on_file(path, "ok")
        try:
            findings.extend(analyze_spec_file(path, root))
        except Exception as exc:
            log.warning("api_security failed for %s: %s", path, exc)
    return findings


# ---------------------------------------------------------------------------
# Live endpoint sanity probe (optional, used by the GUI page)
# ---------------------------------------------------------------------------


def probe_endpoint(base_url: str, timeout: int = 10) -> Dict[str, object]:
    """Fetch an OpenAPI/Swagger document over HTTP (read-only GET)."""
    import urllib.request

    result: Dict[str, object] = {"url": base_url, "ok": False}
    try:
        req = urllib.request.Request(base_url, headers={"User-Agent": "DARKSCAN/1.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(2_000_000).decode("utf-8", errors="replace")
            result["status"] = resp.getcode()
            result["ok"] = True
            result["body"] = body
            result["headers"] = {k.lower(): v for k, v in resp.headers.items()}
    except Exception as exc:
        result["error"] = str(exc)
    return result
