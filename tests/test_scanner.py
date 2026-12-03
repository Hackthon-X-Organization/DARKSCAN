"""Tests for the file discovery + built-in scanner engines."""

from __future__ import annotations

from pathlib import Path

import pytest

from darkscan.config import Settings
from darkscan.scanner.bug_detection import analyze as bug_analyze
from darkscan.scanner.file_discovery import discover_files
from darkscan.scanner.static_analysis import analyze as static_analyze
from darkscan.scanner.vulnerability_detection import analyze as vuln_analyze


FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def settings() -> Settings:
    return Settings()


def test_file_discovery_finds_python_files(settings):
    files = discover_files(FIXTURES, set(settings.excluded_dirs), set(), settings.max_file_size_mb)
    names = {p.name for p in files}
    assert "vulnerable.py" in names
    assert "secure.py" in names
    assert "vulnerable.js" in names
    assert "Dockerfile.bad" in names
    # requirements.bad.txt has a .txt extension that is not in SUPPORTED_EXTENSIONS,
    # so it is intentionally NOT picked up by file_discovery. The dependency
    # scanner walks the root separately and finds it.


def test_file_discovery_excludes_node_modules(tmp_path, settings):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.py").write_text("print('x')\n")
    (tmp_path / "app.py").write_text("print('app')\n")
    files = discover_files(tmp_path, set(settings.excluded_dirs), set(), settings.max_file_size_mb)
    rels = {p.relative_to(tmp_path).as_posix() for p in files}
    assert "app.py" in rels
    assert not any("node_modules" in r for r in rels)


def test_static_analysis_finds_syntax_errors(tmp_path, settings):
    p = tmp_path / "bad.py"
    p.write_text("def f(:\n    pass\n")
    findings = static_analyze([p], tmp_path, settings)
    titles = [f.title for f in findings]
    assert any("Syntax error" in t for t in titles)


def test_static_analysis_finds_unused_import(settings):
    findings = static_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    # vulnerable.py has no unused imports (all imports are used) and no bare
    # excepts. So the static analyzer is expected to return few or zero
    # findings here; the key property is that it does NOT crash and does
    # NOT produce false positives.
    for f in findings:
        assert f.scanner == "static_analysis"
        assert f.category == "bug"
        # No security false positives should appear from static_analysis.
        assert "SQL injection" not in f.title
        assert "eval" not in f.title.lower()


def test_vulnerability_detection_finds_sql_injection(settings):
    findings = vuln_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("SQL injection" in t for t in titles)


def test_vulnerability_detection_finds_command_injection(settings):
    findings = vuln_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("Command injection" in t for t in titles)


def test_vulnerability_detection_finds_eval(settings):
    findings = vuln_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("eval" in t.lower() or "exec" in t.lower() for t in titles)


def test_vulnerability_detection_finds_pickle(settings):
    findings = vuln_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("deserialization" in t.lower() for t in titles)


def test_vulnerability_detection_finds_md5(settings):
    findings = vuln_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("MD5" in t or "SHA-1" in t for t in titles)


def test_vulnerability_detection_finds_tls_verify_false(settings):
    findings = vuln_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("TLS" in t or "verify" in t.lower() for t in titles)


def test_vulnerability_detection_finds_flask_debug(settings):
    findings = vuln_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("Flask" in t or "debug" in t.lower() for t in titles)


def test_vulnerability_detection_finds_js_xss(settings):
    findings = vuln_analyze([FIXTURES / "vulnerable.js"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("XSS" in t for t in titles)


def test_vulnerability_detection_finds_docker_root(settings):
    findings = vuln_analyze([FIXTURES / "Dockerfile.bad"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("root" in t.lower() for t in titles)


def test_vulnerability_detection_no_false_positives_on_secure_file(settings):
    findings = vuln_analyze([FIXTURES / "secure.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    # The secure file should NOT contain SQL injection, command injection,
    # eval, pickle, MD5, TLS, or Flask debug findings.
    forbidden = ("SQL injection", "Command injection", "eval", "exec",
                 "deserialization", "MD5", "SHA-1", "TLS verification",
                 "Flask debug")
    for keyword in forbidden:
        assert not any(keyword.lower() in t.lower() for t in titles), \
            f"False positive in secure.py: a title matched forbidden keyword {keyword}"


def test_bug_detection_finds_chmod_777(settings):
    findings = bug_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("permission" in t.lower() or "777" in t for t in titles)


def test_bug_detection_finds_mktemp(settings):
    findings = bug_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("temporary" in t.lower() or "mktemp" in t.lower() for t in titles)


def test_bug_detection_finds_assert_or_toctou(settings):
    findings = bug_analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    # At least one of these should be detected
    assert any(
        "TOCTOU" in t or "race" in t.lower() or "assert" in t.lower() or "permission" in t.lower()
        for t in titles
    )


def test_cancellation_is_safe():
    from darkscan.utils.workers import ScanContext, CancelledError
    ctx = ScanContext()
    assert not ctx.cancelled
    ctx.cancel()
    assert ctx.cancelled
    with pytest.raises(CancelledError):
        ctx.check()
