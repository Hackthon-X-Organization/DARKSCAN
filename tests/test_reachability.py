"""Regression tests: dependency reachability (additive in v1.1)."""

from darkscan.models import DependencyFinding
from darkscan.scanner import reachability


def _dep(pkg, version="1.0.0"):
    return DependencyFinding(
        title=f"Vulnerable: {pkg}", description="d", file_path="requirements.txt",
        line_number=0, severity="high", confidence="high",
        scanner="dependency_scanner", category="dependency",
        cve="CVE-0000-0000", package=pkg, installed_version=version,
    )


def test_python_import_marks_reachable(tmp_path):
    dep = _dep("django")
    (tmp_path / "app.py").write_text("import django\nprint(django.__version__)\n", encoding="utf-8")
    reachability.analyze_reachability([dep], [tmp_path / "app.py"])
    assert dep.reachable == "yes"
    assert "app.py" in dep.reachability_evidence


def test_unimported_package_marked_not_reachable(tmp_path):
    dep = _dep("flask")
    (tmp_path / "app.py").write_text("import django\n", encoding="utf-8")
    reachability.analyze_reachability([dep], [tmp_path / "app.py"])
    assert dep.reachable == "no"


def test_js_require_marks_reachable(tmp_path):
    dep = _dep("lodash")
    (tmp_path / "index.js").write_text("const lodash = require('lodash');\n", encoding="utf-8")
    reachability.analyze_reachability([dep], [tmp_path / "index.js"])
    assert dep.reachable == "yes"


def test_unknown_when_no_analyzable_source(tmp_path):
    dep = _dep("requests")
    (tmp_path / "notes.txt").write_text("no code here\n", encoding="utf-8")
    reachability.analyze_reachability([dep], [tmp_path / "notes.txt"])
    assert dep.reachable == "unknown"


def test_submodule_import_matches_base_package(tmp_path):
    dep = _dep("yaml")
    (tmp_path / "loader.py").write_text("import yaml.safe_load as load\n", encoding="utf-8")
    reachability.analyze_reachability([dep], [tmp_path / "loader.py"])
    assert dep.reachable == "yes"


def test_non_dependency_findings_untouched(tmp_path):
    plain = DependencyFinding(title="t", description="d", file_path="x", category="security")
    reachability.analyze_reachability([plain], [])
    assert plain.reachable == "unknown"
