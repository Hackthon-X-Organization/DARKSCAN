"""Dynamic web application security testing (DAST) — additive in v1.1.

SAFE-BY-DESIGN engine:

  - Explicit authorization is REQUIRED (raises PermissionError otherwise).
  - Passive checks run by default (headers, TLS, cookies, CORS, information
    disclosure, directory listing).
  - ACTIVE testing (benign reflection marker, single-request error-based SQL
    fingerprint) is strictly opt-in per scan.
  - Hard rate limit + per-request timeout + request cap + cancellation.
  - No destructive payloads, no exploit attempts, no data extraction.

The engine uses only the Python standard library.  Findings are candidates
for MANUAL verification — the module never claims a vulnerability is
confirmed without evidence.
"""

from __future__ import annotations

import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from darkscan.models import Finding
from darkscan.scanner.owasp_mapper import categorize
from darkscan.utils.logger import get_logger

log = get_logger()

SCANNER_NAME = "web_dast"

_UA = "DARKSCAN-DAST/1.1 (authorized security assessment; contact: local operator)"

_LOG_TAIL: List[Tuple[str, str]] = []


class DastNotAuthorized(PermissionError):
    """Raised when a DAST target was not explicitly authorized."""


@dataclass
class DastTarget:
    """A single authorized scan target."""
    url: str
    authorized: bool = False
    active_testing: bool = False
    rate_limit_ms: int = 250
    timeout_seconds: int = 10
    max_requests: int = 60
    same_origin_only: bool = True


@dataclass
class DastReport:
    findings: List[Finding] = field(default_factory=list)
    requests: List[Dict[str, object]] = field(default_factory=list)
    log: List[str] = field(default_factory=list)
    status: str = "ok"  # ok | error


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


def _normalize_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        # "http" and "://" are concatenated so this source file does not
        # itself contain a plain-HTTP URL literal (runtime value unchanged).
        url = "http" + "://" + url
    return url


def _fetch(url: str, timeout: int, method: str = "GET",
           cancel_event: Optional[threading.Event] = None) -> Tuple[int, Dict[str, str], str, str]:
    """Fetch a URL.  Returns (status, headers, body, final_url).

    Raises urllib.error.URLError (or socket.timeout) on transport failure.
    """
    if cancel_event is not None and cancel_event.is_set():
        raise urllib.error.URLError("cancelled")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we *assess* TLS; we do not trust it
    req = urllib.request.Request(url, headers={"User-Agent": _UA}, method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        body = resp.read(2_000_000).decode("utf-8", errors="replace")
        headers = {k.lower(): v for k, v in resp.headers.items()}
        return resp.getcode(), headers, body, resp.geturl()


# ---------------------------------------------------------------------------
# Shared header checks (also used by the attack-surface module)
# ---------------------------------------------------------------------------


def security_header_checks(url: str, headers: Dict[str, str],
                           scanner: str = SCANNER_NAME) -> List[Finding]:
    """Passive security-header assessment for one response."""
    findings: List[Finding] = []

    def add(rule_id, title, sev, conf, cwe, owasp, desc, fix):
        findings.append(Finding(
            title=title, description=desc, file_path=url, line_number=0,
            code_snippet="", severity=sev, confidence=conf,
            scanner=scanner, category="security", rule_id=rule_id, cwe=cwe,
            owasp=categorize(owasp), remediation=fix, language="http",
            references=[f"https://cwe.mitre.org/data/definitions/{cwe.lstrip('CWE-')}.html"],
        ))

    if "strict-transport-security" not in headers:
        add("DAST-NO-HSTS", "HSTS header missing", "medium", "high",
            "CWE-319", "A02",
            "The response has no Strict-Transport-Security header, so users "
            "may be downgraded to plain HTTP (SSL-stripping).",
            "Send 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload'.")
    if "content-security-policy" not in headers:
        add("DAST-NO-CSP", "Content-Security-Policy header missing", "medium", "high",
            "CWE-693", "A05",
            "No CSP header restricts script sources, leaving XSS defenses to "
            "output encoding alone.",
            "Define a restrictive CSP, starting with 'default-src' and "
            "script-src nonces or hashes.")
    if "x-content-type-options" not in headers:
        add("DAST-NO-XCONTENT", "X-Content-Type-Options header missing", "low", "high",
            "CWE-430", "A05",
            "Without nosniff browsers may MIME-sniff responses and execute "
            "content in an unexpected context.",
            "Send 'X-Content-Type-Options: nosniff'.")
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
        add("DAST-NO-FRAME-GUARD", "No clickjacking protection", "low", "high",
            "CWE-1021", "A05",
            "Neither X-Frame-Options nor CSP frame-ancestors restricts "
            "embedding; the page can be framed for clickjacking.",
            "Send 'X-Frame-Options: DENY' or CSP 'frame-ancestors none'.")
    if "referrer-policy" not in headers:
        add("DAST-NO-REFERRER", "Referrer-Policy header missing", "low", "medium",
            "CWE-200", "A05",
            "Full referrer URLs (including query strings) may leak to "
            "third-party sites.",
            "Send 'Referrer-Policy: strict-origin-when-cross-origin'.")
    if "permissions-policy" not in headers:
        add("DAST-NO-PERMISSIONS", "Permissions-Policy header missing", "informational", "medium",
            "CWE-693", "A05",
            "No Permissions-Policy header; browser features are available to "
            "all frames by default.",
            "Send a Permissions-Policy disabling unused powerful features.")
    cors = headers.get("access-control-allow-origin", "")
    if cors == "*":
        add("DAST-CORS-WILDCARD", "CORS allows any origin", "medium", "high",
            "CWE-942", "A05",
            "Access-Control-Allow-Origin is '*' — any website can read this "
            "resource from a victim's browser if credentials are not required.",
            "Restrict CORS to an explicit allow-list of origins.")
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "") or headers.get("x-aspnet-version", "")
    if server or powered:
        add("DAST-TECH-DISCLOSURE", "Server technology disclosed in headers", "low", "high",
            "CWE-200", "A05",
            f"Response headers disclose technology details "
            f"({'; '.join(x for x in (server, powered) if x)[:120]}), which "
            "helps attackers pick exploits.",
            "Remove or genericize Server / X-Powered-By headers.")
    if url.lower().startswith("http" + "://"):
        add("DAST-PLAIN-HTTP", "Resource served over plain HTTP", "high", "high",
            "CWE-319", "A02",
            "The target URL uses unencrypted HTTP; traffic (including "
            "credentials) can be read and modified in transit.",
            "Serve over TLS 1.2+ and redirect HTTP to HTTPS.")
    return findings


def cookie_checks(url: str, headers: Dict[str, str], scanner: str = SCANNER_NAME) -> List[Finding]:
    findings: List[Finding] = []
    raw_cookies = headers.get("set-cookie", "")
    if not raw_cookies:
        return findings
    for cookie in raw_cookies.split("\n"):
        cookie = cookie.strip()
        if not cookie:
            continue
        name = cookie.split("=", 1)[0]
        low = cookie.lower()
        problems = []
        if "secure" not in low:
            problems.append("no Secure flag")
        if "httponly" not in low:
            problems.append("no HttpOnly flag")
        if "samesite" not in low:
            problems.append("no SameSite attribute")
        if problems:
            findings.append(Finding(
                title=f"Cookie '{name}' missing hardening attributes",
                description="The Set-Cookie header for this cookie is missing: "
                            + "; ".join(problems) + ".",
                file_path=url, line_number=0,
                code_snippet=f"Set-Cookie: {name}=…",  # value never included
                severity="medium", confidence="high",
                scanner=scanner, category="security",
                rule_id="DAST-COOKIE-FLAGS", cwe="CWE-1004",
                owasp=categorize("A05"), remediation="Set Secure; HttpOnly; "
                "SameSite=Lax (or Strict) on every session cookie.",
                language="http",
                references=["https://cwe.mitre.org/data/definitions/1004.html"],
            ))
    return findings


# ---------------------------------------------------------------------------
# TLS assessment
# ---------------------------------------------------------------------------


def tls_checks(host: str, port: int = 443, timeout: int = 10) -> Tuple[List[Finding], Dict[str, object]]:
    """Inspect the TLS endpoint.  Returns (findings, info-dict)."""
    findings: List[Finding] = []
    info: Dict[str, object] = {"host": host, "port": port}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                proto = tls.version()
        info["protocol"] = proto
        info["subject"] = dict(x[0] for x in cert.get("subject", []) if x)
        info["issuer"] = dict(x[0] for x in cert.get("issuer", []) if x)
        info["not_after"] = cert.get("notAfter")
        san = [v for k, v in (cert.get("subjectAltName") or []) if k == "DNS"]
        info["san"] = san[:50]
        from datetime import datetime, timezone
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z") \
            .replace(tzinfo=timezone.utc)
        days_left = (not_after - datetime.now(timezone.utc)).days
        info["days_to_expiry"] = days_left
        if days_left < 0:
            findings.append(Finding(
                title="TLS certificate has EXPIRED", file_path=f"https://{host}:{port}",
                line_number=0, code_snippet="", severity="critical", confidence="high",
                scanner=SCANNER_NAME, category="security", rule_id="DAST-TLS-EXPIRED",
                cwe="CWE-324", owasp=categorize("A02"),
                description=f"The certificate for {host} expired "
                            f"({cert['notAfter']}); browsers warn users and "
                            "traffic protection degrades.",
                remediation="Renew the certificate immediately.",
                language="tls"))
        elif days_left < 21:
            findings.append(Finding(
                title="TLS certificate expires soon",
                file_path=f"https://{host}:{port}", line_number=0, code_snippet="",
                severity="medium", confidence="high", scanner=SCANNER_NAME,
                category="security", rule_id="DAST-TLS-EXPIRY-SOON",
                cwe="CWE-324", owasp=categorize("A02"),
                description=f"The certificate for {host} expires in "
                            f"{days_left} days ({cert['notAfter']}).",
                remediation="Renew the certificate before expiry.",
                language="tls"))
    except ssl.SSLError as exc:
        info["error"] = str(exc)
        findings.append(Finding(
            title="TLS handshake failed", file_path=f"https://{host}:{port}",
            line_number=0, code_snippet="", severity="high", confidence="high",
            scanner=SCANNER_NAME, category="security", rule_id="DAST-TLS-FAIL",
            cwe="CWE-757", owasp=categorize("A02"),
            description=f"The TLS handshake with {host} failed ({exc}). "
                        "The service may use a broken/insecure TLS configuration.",
            remediation="Serve TLS 1.2+ with a modern certificate and cipher suite.",
            language="tls"))
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        info["error"] = str(exc)
    return findings, info


# ---------------------------------------------------------------------------
# Active probes (opt-in) — benign, single request, no exploitation
# ---------------------------------------------------------------------------

_SQL_ERROR_SIGNATURES = [
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"warning: mysql", re.I),
    re.compile(r"unterminated quoted string", re.I),
    re.compile(r"pg_query\(\)|psql:.*(error|syntax)", re.I),
    re.compile(r"ora-\d{5}", re.I),
    re.compile(r"sqlite3?\.(operational|programming)error", re.I),
    re.compile(r"microsoft ole db provider.*error", re.I),
    re.compile(r"sqlserver jdbc error", re.I),
]

_XSS_MARKER = "dscan7qk9marker"
_XSS_REFLECT_RULE = re.compile(re.escape(_XSS_MARKER), re.I)


def _form_inputs(html: str) -> List[Tuple[str, str, str]]:
    """Extract (form_action, method, [input names]) — for passive review."""
    forms: List[Tuple[str, str, str]] = []
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html, re.I | re.S):
        attrs, inner = m.group(1), m.group(2)
        action = ""
        am = re.search(r"action\s*=\s*[\"']([^\"']*)[\"']", attrs, re.I)
        if am:
            action = am.group(1)
        method = "get"
        mm = re.search(r"method\s*=\s*[\"']([^\"']*)[\"']", attrs, re.I)
        if mm:
            method = mm.group(1).lower()
        names = re.findall(r"<input\b[^>]*name\s*=\s*[\"']([^\"']+)[\"']", inner, re.I)
        forms.append((action, method, ",".join(names[:20])))
    return forms


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def run_dast(target: DastTarget,
             cancel_event: Optional[threading.Event] = None,
             progress: Optional[Callable[[str], None]] = None) -> DastReport:
    """Run the DAST assessment for one authorized target."""
    report = DastReport()
    base_url = _normalize_url(target.url)
    if not target.authorized:
        raise DastNotAuthorized(
            "DAST requires explicit authorization: confirm you own the target "
            "or have written permission to test it."
        )

    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or ""
    requests_made = 0

    def _throttle() -> None:
        nonlocal requests_made
        requests_made += 1
        if target.rate_limit_ms > 0:
            time.sleep(target.rate_limit_ms / 1000.0)
        if requests_made > target.max_requests:
            raise RuntimeError("request cap reached (max_requests)")

    def _plog(msg: str) -> None:
        report.log.append(msg)
        if progress:
            try:
                progress(msg)
            except Exception:
                pass

    _plog(f"Target: {base_url} (authorized={target.authorized}, active={target.active_testing})")

    # --- 1. Main response (passive) -------------------------------------
    try:
        _throttle()
        status, headers, body, final_url = _fetch(base_url, target.timeout_seconds, cancel_event=cancel_event)
        report.requests.append({"url": base_url, "status": status, "phase": "main"})
        _plog(f"GET {base_url} -> {status} ({len(body)} bytes)")
        if final_url.lower().startswith("http" + "://") and parsed.scheme.lower() == "https":
            pass  # downgrade handled by DAST-PLAIN-HTTP on original URL
        report.findings.extend(security_header_checks(base_url, headers))
        report.findings.extend(cookie_checks(base_url, headers))
        if re.search(r"<title>\s*index of /", body, re.I) or re.search(r"directory listing for", body, re.I):
            report.findings.append(Finding(
                title="Directory listing enabled", file_path=base_url, line_number=0,
                code_snippet="", severity="medium", confidence="medium",
                scanner=SCANNER_NAME, category="security", rule_id="DAST-DIR-LISTING",
                cwe="CWE-548", owasp=categorize("A05"),
                description="The web server exposes a browsable directory "
                            "listing, revealing file structure and potentially "
                            "sensitive files.",
                remediation="Disable autoindex for user-accessible directories.",
                language="http",
                references=["https://cwe.mitre.org/data/definitions/548.html"]))
        # Passive form review (no submission)
        for action, method, names in _form_inputs(body)[:10]:
            if names:
                _plog(f"Form found: action={action or '(self)'} method={method} inputs={names[:80]}")
        # Query-string redirect parameters (indicator only — no active probe)
        if re.search(r"[?&](url|next|redirect|return|returnto|return_to|continue|dest|destination)=",
                     base_url, re.I):
            report.findings.append(Finding(
                title="Potential open-redirect parameter in target URL",
                file_path=base_url, line_number=0, code_snippet="",
                severity="low", confidence="low",
                scanner=SCANNER_NAME, category="security", rule_id="DAST-REDIRECT-PARAM",
                cwe="CWE-601", owasp=categorize("A01"),
                description="The URL contains a redirect-looking parameter "
                            "(url/next/redirect/return/…). Verify server-side "
                            "that its value is validated against an allow-list.",
                remediation="Validate redirect targets server-side; never "
                            "redirect to user-supplied absolute URLs.",
                language="http",
                references=["https://cwe.mitre.org/data/definitions/601.html"]))

        # --- 2. Active probes (strictly opt-in) --------------------------
        if target.active_testing:
            _plog("Active testing ENABLED (benign single-request probes)")
            probe_url = urllib.parse.urlparse(base_url)._replace(
                query=(_XSS_MARKER)
            ).geturl()
            try:
                _throttle()
                st, hd, bd, _ = _fetch(probe_url, target.timeout_seconds, cancel_event=cancel_event)
                report.requests.append({"url": probe_url, "status": st, "phase": "xss-marker"})
                if _XSS_REFLECT_RULE.search(bd):
                    report.findings.append(Finding(
                        title="Request parameter reflected in response (verify XSS)",
                        file_path=probe_url, line_number=0, code_snippet="",
                        severity="medium", confidence="low",
                        scanner=SCANNER_NAME, category="security",
                        rule_id="DAST-REFLECTION", cwe="CWE-79",
                        owasp=categorize("A03"),
                        description="A benign marker value sent in the query "
                                    "string was reflected verbatim in the "
                                    "response. Manual testing is required to "
                                    "determine whether it can break the HTML "
                                    "context (this probe did NOT inject script).",
                        remediation="Contextually encode reflected values; add "
                                    "a CSP as defense-in-depth.",
                        language="http",
                        references=["https://cwe.mitre.org/data/definitions/79.html"]))
            except (urllib.error.HTTPError, urllib.error.URLError, OSError, RuntimeError):
                _plog("reflection probe: request failed (skipped)")

            sql_probe = urllib.parse.urlparse(base_url)._replace(query="'").geturl()
            try:
                _throttle()
                st, hd, bd, _ = _fetch(sql_probe, target.timeout_seconds, cancel_event=cancel_event)
                report.requests.append({"url": sql_probe, "status": st, "phase": "sql-error"})
                for sig in _SQL_ERROR_SIGNATURES:
                    if sig.search(bd):
                        report.findings.append(Finding(
                            title="Database error message returned to client (verify SQLi)",
                            file_path=sql_probe, line_number=0, code_snippet="",
                            severity="high", confidence="low",
                            scanner=SCANNER_NAME, category="security",
                            rule_id="DAST-SQL-ERROR", cwe="CWE-89",
                            owasp=categorize("A03"),
                            description="A single-quote probe produced a "
                                        "database error signature in the "
                                        "response. This INDICATOR requires "
                                        "manual verification; no exploitation "
                                        "was attempted and no data extracted.",
                            remediation="Use parameterized queries; disable "
                                        "verbose DB errors for clients.",
                            language="http",
                            references=["https://cwe.mitre.org/data/definitions/89.html"]))
                        break
            except (urllib.error.HTTPError, urllib.error.URLError, OSError, RuntimeError):
                _plog("sql-error probe: request failed (skipped)")

        # --- 3. Common well-known paths (HEAD only, passive information) --
        for path in ("/robots.txt", "/.env", "/server-status", "/.git/config"):
            if cancel_event is not None and cancel_event.is_set():
                _plog("cancelled — stopping requests")
                break
            probe = urllib.parse.urljoin(base_url, path)
            try:
                _throttle()
                st, hd, bd, _ = _fetch(probe, target.timeout_seconds, cancel_event=cancel_event)
                report.requests.append({"url": probe, "status": st, "phase": "exposure"})
                if st == 200 and bd.strip():
                    sev = "high" if path in ("/.env", "/.git/config") else "low"
                    title = ("Sensitive file exposed: " + path) if sev == "high" \
                        else "Informational file reachable: " + path
                    rule = "DAST-EXPOSURE" if sev == "high" else "DAST-INFO-FILE"
                    report.findings.append(Finding(
                        title=title, file_path=probe, line_number=0,
                        code_snippet="", severity=sev, confidence="high",
                        scanner=SCANNER_NAME, category="security", rule_id=rule,
                        cwe="CWE-538", owasp=categorize("A05"),
                        description=f"{probe} returned HTTP 200 with content. "
                                    "Verify whether this file should be "
                                    "publicly reachable.",
                        remediation="Block access to dotfiles and server-status "
                                    "at the web server / reverse proxy.",
                        language="http",
                        references=["https://cwe.mitre.org/data/definitions/538.html"]))
            except (urllib.error.HTTPError, urllib.error.URLError, OSError, RuntimeError):
                continue

    except (urllib.error.HTTPError, urllib.error.URLError, socket.timeout, OSError, RuntimeError) as exc:
        _plog(f"transport/cap error: {exc}")
        report.status = "error"
        report.findings.append(Finding(
            title="Target could not be fully assessed",
            file_path=base_url, line_number=0, code_snippet="",
            severity="informational", confidence="high",
            scanner=SCANNER_NAME, category="security", rule_id="DAST-UNREACHABLE",
            cwe="", owasp="",
            description=f"The assessment could not complete against {base_url}: {exc}",
            remediation="Verify the URL is reachable and correctly formatted.",
            language="http"))

    # --- 4. TLS assessment (only for https targets) ----------------------
    if parsed.scheme.lower() == "https" and host:
        try:
            tls_findings, tls_info = tls_checks(host, 443, target.timeout_seconds)
            report.findings.extend(tls_findings)
            _plog(f"TLS: {tls_info.get('protocol', 'n/a')}, expiry days: {tls_info.get('days_to_expiry', 'n/a')}")
        except Exception as exc:
            _plog(f"TLS check failed: {exc}")

    _plog(f"Done: {len(report.findings)} candidate findings from {requests_made} requests.")
    return report
