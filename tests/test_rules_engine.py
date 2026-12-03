"""Regression tests: rules engine (additive in v1.1)."""

import pytest

from darkscan.config import Settings
from darkscan.scanner import rules_engine
from darkscan.scanner.rules_engine import (
    import_semgrep_rules,
    list_builtin_rules,
    load_custom_rules,
    run_custom_rules,
    rules_file_hash,
    save_custom_rules,
    validate_rule,
)


@pytest.fixture(autouse=True)
def isolated_rules_file(tmp_path, monkeypatch):
    monkeypatch.setattr(rules_engine, "RULES_FILE", tmp_path / "custom_rules.json")
    return tmp_path / "custom_rules.json"


def test_builtin_rules_enumerated():
    rules = list_builtin_rules()
    ids = {r["id"] for r in rules}
    assert len(rules) > 10
    assert "VULN-DOCKER-ROOT-USER" in ids  # from vulnerability_detection
    assert any(r["engine"] == "bug_detection" for r in rules)


def test_validate_rule_accepts_good_and_rejects_bad():
    ok, errors = validate_rule({
        "id": "ORG-NO-CONSOLE", "title": "console.log in production",
        "description": "debug output", "severity": "low",
        "language": "javascript", "pattern": r"console\.log\(",
    })
    assert ok and not errors

    bad_cases = [
        {},  # everything missing
        {"id": "bad id!", "title": "t", "description": "d", "severity": "x",
         "language": "klingon", "pattern": "("},  # all invalid
    ]
    for case in bad_cases:
        ok, errors = validate_rule(case)
        assert not ok and errors


def test_custom_rules_save_load_roundtrip():
    rule = {"id": "ORG-RULE-1", "title": "t", "description": "d",
            "severity": "medium", "language": "python", "pattern": r"eval\s*\("}
    ok, errors = save_custom_rules([rule])
    assert ok, errors
    loaded = load_custom_rules()
    assert len(loaded) == 1 and loaded[0]["id"] == "ORG-RULE-1"
    # Integrity hash is a stable 16-hex string
    assert len(rules_file_hash()) == 16


def test_save_rejects_invalid_and_duplicate_ids():
    bad = {"id": "no-spaces allowed", "title": "", "description": "", "severity": "?",
           "language": "any", "pattern": "("}
    ok, errors = save_custom_rules([bad])
    assert not ok and errors
    ok, errors = save_custom_rules([
        {"id": "ORG-A", "title": "t", "description": "d", "severity": "low",
         "language": "any", "pattern": "x"},
        {"id": "ORG-A", "title": "t", "description": "d", "severity": "low",
         "language": "any", "pattern": "y"},
    ])
    assert not ok and any("duplicate" in e for e in errors)


def test_run_custom_rules_finds_matches(tmp_path):
    save_custom_rules([{
        "id": "ORG-EVAL", "title": "eval used", "description": "dangerous eval",
        "severity": "high", "language": "python", "pattern": r"eval\s*\(",
    }])
    target = tmp_path / "app.py"
    target.write_text("result = eval(user_input)\n", encoding="utf-8")
    findings = run_custom_rules([target], tmp_path, Settings())
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "ORG-EVAL"
    assert f.scanner == "custom_rules"
    assert f.file_path == "app.py"
    assert f.line_number == 1


def test_run_custom_rules_respects_language(tmp_path):
    save_custom_rules([{
        "id": "ORG-JS", "title": "js only", "description": "d",
        "severity": "low", "language": "javascript", "pattern": "debugger",
    }])
    py_file = tmp_path / "x.py"
    py_file.write_text("debugger  # not javascript\n", encoding="utf-8")
    js_file = tmp_path / "y.js"
    js_file.write_text("debugger;\n", encoding="utf-8")
    findings = run_custom_rules([py_file, js_file], tmp_path, Settings())
    assert len(findings) == 1
    assert findings[0].file_path == "y.js"


def test_semgrep_import_converts_pattern_regex(tmp_path):
    pack = tmp_path / "pack.yaml"
    pack.write_text("""
rules:
  - id: no-weak-hash
    pattern-regex: (sha1|md5)
    message: weak hash used
    severity: WARNING
    languages: [python]
    metadata:
      cwe:
        - "CWE-327: Some description"
  - id: taint-mode-rule
    mode: taint
    pattern-sources:
      - source(\\()
    pattern-sinks:
      - sink(\\()
    severity: ERROR
""", encoding="utf-8")
    result = import_semgrep_rules(str(pack))
    assert result["imported"] == 2
    assert result["converted"] == 1      # only pattern-regex converted
    assert result["skipped"] == 1        # taint-mode NOT faked
    loaded = load_custom_rules()
    assert loaded and loaded[0]["id"] == "NO-WEAK-HASH"
    assert loaded[0]["severity"] == "medium"
    assert loaded[0]["cwe"] == "CWE-327"


def test_semgrep_import_rejects_non_packs(tmp_path):
    junk = tmp_path / "notapack.yaml"
    junk.write_text("just: text\n", encoding="utf-8")
    result = import_semgrep_rules(str(junk))
    assert result["imported"] == 0
    assert result["errors"]


def test_disabled_builtin_rule_is_skipped(tmp_path):
    """settings.disabled_rule_ids must suppress findings from both engines."""
    from darkscan.scanner import bug_detection, vulnerability_detection

    vuln_file = tmp_path / "app.py"
    vuln_file.write_text('subprocess.run("ls " + cmd, shell=True)\n'
                         'assert False, "removed later"\n',
                         encoding="utf-8")
    ids = {r["id"] for r in list_builtin_rules()}
    assert "VULN-CMD-INJECT-SHELL-TRUE" in ids

    settings = Settings()
    settings.disabled_rule_ids = sorted(ids)  # disable EVERYTHING built-in
    findings_v = vulnerability_detection.analyze([vuln_file], tmp_path, settings)
    assert not findings_v, "disabled vulnerability rules still fired"
    findings_b = bug_detection.analyze([vuln_file], tmp_path, settings)
    assert not findings_b, "disabled bug rules still fired"

    # And enabled again -> findings return
    settings.disabled_rule_ids = []
    findings_v2 = vulnerability_detection.analyze([vuln_file], tmp_path, settings)
    assert findings_v2
    assert any(f.rule_id == "VULN-CMD-INJECT-SHELL-TRUE" for f in findings_v2)
