"""Tests for finding fingerprint stability, secret deduplication and the
new provider rules / detection improvements."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from darkscan.config import Settings
from darkscan.scanner.secret_scanner import analyze as secret_analyze
from darkscan.scanner.vulnerability_detection import analyze as vuln_analyze


@pytest.fixture
def settings() -> Settings:
    return Settings()


def test_new_provider_rules_detect_gitlab_gcp_etc(settings):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        p = td / "tokens.py"
        p.write_text(
            "gitlab_token = \"" + "glpat-" + "AbCdEf1234567890GhIjKl" + "\"\n"
            "gcp_secret = \"" + "GOCSPX-" + "zyxwvutsrqponmlkjihgfedcba123456" + "\"\n"
            "pypi = \"" + "pypi-" + "AgEIcHlwaS5vcmcAAAAABCDEFGH\"\n"
        )
        findings = secret_analyze([p], td, settings)
        types = {getattr(f, "secret_type", "") for f in findings}
        assert "GITLAB-PAT" in types
        assert "GCP-OAUTH-CLIENT-SECRET" in types
        assert "PYPI-TOKEN" in types


def test_secret_dedupe_collapses_overlapping_pem_rules(settings):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        p = td / "key.pem"
        p.write_text("-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----\nabc\n-----END-----\n")
        findings = secret_analyze([p], td, settings)
        pem_findings = [f for f in findings
                        if getattr(f, "secret_type", "") in ("PRIVATE-KEY-PEM", "SSH-PRIV-KEY-BLOCK")]
        assert len(pem_findings) <= 1, "the same key header must not be reported twice"


def test_insecure_http_namespace_urls_not_flagged(settings):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        p = td / "doc.py"
        p.write_text(
            '# see http://www.w3.org/2001/XMLSchema for the schema\n'
            'XSD_NS = "http://www.w3.org/2001/XMLSchema-instance"\n'
        )
        findings = vuln_analyze([p], td, settings)
        assert not [f for f in findings if f.rule_id == "VULN-INSECURE-HTTP"], \
            "namespace URLs are documentation, not traffic"


def test_insecure_http_comment_not_flagged(settings):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        p = td / "doc2.py"
        p.write_text('# TODO switch to https:// (currently http' + '://api.internal)\n')
        findings = vuln_analyze([p], td, settings)
        assert not [f for f in findings if f.rule_id == "VULN-INSECURE-HTTP"]


def test_random_without_security_context_downgraded(settings):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        p = td / "dice.py"
        p.write_text("import random\nroll = random.randint(1, 6)\n")
        findings = vuln_analyze([p], td, settings)
        random_findings = [f for f in findings if f.rule_id == "VULN-RANDOM-SECURITY"]
        assert random_findings
        assert random_findings[0].severity.value == "low"


def test_random_with_security_context_keeps_medium(settings):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        p = td / "token.py"
        p.write_text(
            "import random\n"
            "# generate session token\n"
            "token = random.random()\n"
        )
        findings = vuln_analyze([p], td, settings)
        random_findings = [f for f in findings if f.rule_id == "VULN-RANDOM-SECURITY"]
        assert random_findings
        assert random_findings[0].severity.value == "medium"


def test_new_targeted_rules(tmp_path, settings):
    # Open redirect (Python)
    (tmp_path / "redir.py").write_text(
        "from flask import redirect, request\n"
        "def go():\n"
        "    return redirect(request.args.get('next'))\n"
    )
    f1 = vuln_analyze([tmp_path / "redir.py"], tmp_path, settings)
    assert any(f.rule_id == "VULN-OPEN-REDIRECT-PY" for f in f1)

    # PHP shell_exec with variable
    php = tmp_path / "cmd.php"
    php.write_text("<?php\n$output = shell_exec($user_input);\n?>\n")
    f2 = vuln_analyze([php], tmp_path, settings)
    assert any(f.rule_id == "VULN-CMD-INJECT-PHP-EXEC" for f in f2)

    # JS child_process.exec with interpolation
    js = tmp_path / "run.js"
    js.write_text("const { exec } = require('child_process');\nexec(`ls ${userDir}`);\n")
    f3 = vuln_analyze([js], tmp_path, settings)
    assert any(f.rule_id == "VULN-CMD-INJECT-JS-CHILDPROC" for f in f3)


def test_finding_rule_ids_present(settings):
    files = [Path(__file__).parent / "fixtures" / "vulnerable.py"]
    findings = vuln_analyze(files, files[0].parent, settings)
    assert findings
    assert all(f.rule_id for f in findings), "every vulnerability finding must carry a rule id"
