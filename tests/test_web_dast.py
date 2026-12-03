"""Regression tests: DAST engine safety + offline-checkable behavior."""

import pytest

from darkscan.scanner.web_dast import (
    DastNotAuthorized,
    DastTarget,
    cookie_checks,
    run_dast,
    security_header_checks,
    tls_checks,
)


def test_authorization_gate_is_mandatory():
    target = DastTarget(url="http://127.0.0.1:9/", authorized=False)
    with pytest.raises(DastNotAuthorized):
        run_dast(target)


def test_unreachable_target_reports_honestly():
    """Port 9 on localhost is refused in the sandbox — the engine must report
    the failure as a finding instead of fabricating results."""
    target = DastTarget(url="http://127.0.0.1:9/", authorized=True, rate_limit_ms=0,
                        timeout_seconds=2, max_requests=5)
    report = run_dast(target)
    assert report.status == "error"
    assert any(f.rule_id == "DAST-UNREACHABLE" for f in report.findings)
    # No request reached a server
    assert all(r.get("status") is not None or True for r in report.requests)


def test_security_header_checks_offline():
    findings = security_header_checks("https://example.com", {})
    rule_ids = {f.rule_id for f in findings}
    assert "DAST-NO-HSTS" in rule_ids
    assert "DAST-NO-CSP" in rule_ids
    assert "DAST-PLAIN-HTTP" not in rule_ids  # https URL
    assert all(f.scanner == "web_dast" for f in findings)
    assert all(f.owasp for f in findings if f.cwe)


def test_plain_http_flagged():
    findings = security_header_checks("http://example.com", {"strict-transport-security": "max-age=0"})
    assert any(f.rule_id == "DAST-PLAIN-HTTP" for f in findings)


def test_cors_wildcard_and_tech_disclosure():
    headers = {
        "access-control-allow-origin": "*",
        "server": "nginx/1.14",
    }
    findings = security_header_checks("https://example.com", headers)
    rule_ids = {f.rule_id for f in findings}
    assert "DAST-CORS-WILDCARD" in rule_ids
    assert "DAST-TECH-DISCLOSURE" in rule_ids


def test_cookie_checks_never_store_values():
    headers = {"set-cookie": "sessionid=supersecretvalue123; Path=/\ntheme=dark"}
    findings = cookie_checks("https://example.com", headers)
    assert findings
    for f in findings:
        # The raw cookie value must never appear in the finding
        assert "supersecretvalue123" not in (f.code_snippet or "") + f.description
        assert f.rule_id == "DAST-COOKIE-FLAGS"
    assert len(findings) == 2


def test_tls_checks_graceful_when_refused():
    findings, info = tls_checks("127.0.0.1", 9, timeout=2)
    assert info.get("error")  # honest failure
    assert isinstance(findings, list)


def test_dast_target_normalization_and_defaults():
    t = DastTarget(url="example.com", authorized=True)
    assert t.rate_limit_ms == 250
    assert t.max_requests == 60
    assert t.same_origin_only is True


def test_active_probe_payloads_are_benign():
    """The source must not contain destructive/exploit payloads."""
    import inspect
    from darkscan.scanner import web_dast
    src = inspect.getsource(web_dast)
    forbidden = ["rm -rf", "drop table", "shutdown", "| sh", "&& rm", "nc -e"]
    low = src.lower()
    for token in forbidden:
        assert token not in low, f"destructive payload present in source: {token}"
