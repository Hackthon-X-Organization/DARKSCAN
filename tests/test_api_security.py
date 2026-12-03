"""Regression tests: API security engine (additive in v1.1)."""

import json

from darkscan.scanner import api_security
from darkscan.config import Settings


def _write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


SPEC_NO_SECURITY = {
    "openapi": "3.0.3",
    "info": {"title": "Demo", "version": "1.0"},
    "servers": [{"url": "https://api.example.com"}],
    "paths": {
        "/users": {
            "get": {
                "responses": {"200": {"description": "ok", "content": {
                    "application/json": {"schema": {"properties": {"password": {"type": "string"}}}}}}},
            }
        }
    },
}

SPEC_WITH_SECURITY = {
    "openapi": "3.0.3",
    "info": {"title": "Demo", "version": "1.0"},
    "servers": [{"url": "https://api.example.com"}],
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearer": []}],
    "paths": {"/users": {"get": {"responses": {"200": {"description": "ok"}}}}},
}


def test_missing_security_definition_flagged(tmp_path):
    path = _write(tmp_path, "openapi.json", json.dumps(SPEC_NO_SECURITY))
    findings = api_security.analyze_spec_file(path, tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "API-NO-SECURITY-DEF" in rule_ids
    assert "API-ENDPOINT-NO-AUTH" in rule_ids


def test_schemes_without_global_security_flagged(tmp_path):
    spec = dict(SPEC_WITH_SECURITY)
    del spec["security"]  # schemes exist but nothing applies them
    path = _write(tmp_path, "openapi.json", json.dumps(spec))
    findings = api_security.analyze_spec_file(path, tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "API-NO-SECURITY-DEF" not in rule_ids
    assert "API-NO-GLOBAL-SECURITY" in rule_ids


def test_sensitive_response_field_flagged(tmp_path):
    path = _write(tmp_path, "openapi.json", json.dumps(SPEC_NO_SECURITY))
    findings = api_security.analyze_spec_file(path, tmp_path)
    assert any(f.rule_id == "API-SENSITIVE-RESPONSE" for f in findings)


def test_secured_spec_clean(tmp_path):
    path = _write(tmp_path, "openapi.json", json.dumps(SPEC_WITH_SECURITY))
    findings = api_security.analyze_spec_file(path, tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "API-NO-SECURITY-DEF" not in rule_ids
    assert "API-NO-GLOBAL-SECURITY" not in rule_ids
    assert "API-ENDPOINT-NO-AUTH" not in rule_ids


def test_plain_http_server_flagged(tmp_path):
    spec = dict(SPEC_WITH_SECURITY)
    spec["servers"] = [{"url": "http://api.example.com"}]
    path = _write(tmp_path, "openapi.json", json.dumps(spec))
    findings = api_security.analyze_spec_file(path, tmp_path)
    assert any(f.rule_id == "API-HTTP-SERVER" for f in findings)


def test_rate_limit_documentation_indicator(tmp_path):
    path = _write(tmp_path, "openapi.json", json.dumps(SPEC_WITH_SECURITY))
    findings = api_security.analyze_spec_file(path, tmp_path)
    assert any(f.rule_id == "API-NO-RATELIMIT-DOC" for f in findings)


def test_graphql_no_auth_directive(tmp_path):
    sdl = '''
directive @auth on FIELD_DEFINITION

type Query {
  me: User
  users: [User!]!
}

type User { id: ID! name: String }
'''
    path = _write(tmp_path, "schema.graphql", sdl)
    findings = api_security.analyze_spec_file(path, tmp_path)
    assert any(f.rule_id == "API-GQL-NO-AUTH" for f in findings)
    # Static-only honesty note present
    assert any(f.rule_id == "API-GQL-STATIC-ONLY" for f in findings)


def test_swagger2_host_without_tls(tmp_path):
    spec = {"swagger": "2.0", "info": {"title": "x", "version": "1"},
            "host": "api.example.com", "paths": {}}
    path = _write(tmp_path, "swagger.json", json.dumps(spec))
    findings = api_security.analyze_spec_file(path, tmp_path)
    assert any(f.rule_id == "API-HTTP-HOST" for f in findings)


def test_discovery_over_file_set(tmp_path):
    _write(tmp_path, "openapi.json", json.dumps(SPEC_NO_SECURITY))
    _write(tmp_path, "readme.md", "# not a spec")
    files = [tmp_path / "openapi.json", tmp_path / "readme.md"]
    settings = Settings()
    findings = api_security.analyze(files, tmp_path, settings)
    assert any(f.rule_id == "API-NO-SECURITY-DEF" for f in findings)


def test_yaml_spec_regex_fallback_without_yaml_parse(tmp_path):
    """When PyYAML cannot parse (or the file is invalid YAML), the regex
    fallback still reports the missing security definition honestly."""
    path = _write(tmp_path, "openapi.yaml", "openapi: 3.0.0\npaths: {}\nnot: [valid")
    findings = api_security.analyze_spec_file(path, tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "API-NO-SECURITY-DEF" in rule_ids
