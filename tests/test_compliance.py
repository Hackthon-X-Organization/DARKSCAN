"""Regression tests: compliance mapping (additive in v1.1)."""

from darkscan.models import Finding
from darkscan.scanner import compliance
from darkscan.scanner.compliance import DISCLAIMER, map_all, map_framework, to_dict


def _f(**kw):
    defaults = dict(title="SQL injection", description="d", file_path="a.py",
                    line_number=1, severity="high", confidence="high",
                    scanner="vulnerability_detection", category="security",
                    rule_id="VULN-SQL-INJECT-PY", cwe="CWE-89",
                    owasp="A03:2021-Injection")
    defaults.update(kw)
    return Finding(**defaults)


def test_owasp_top10_direct_mapping():
    result = map_framework("owasp_top10", [_f(), _f(file_path="b.py", line_number=2)])
    assert result.controls["A03:2021-Injection"].count == 2
    assert result.mapped_findings == 2
    assert result.unmapped_findings == 0


def test_cwe_top25_membership():
    findings = [_f(), _f(cwe="CWE-78", owasp="", title="cmd injection")]
    result = map_framework("cwe_top25", findings)
    assert set(result.controls) == {"CWE-89", "CWE-78"}
    # A CWE outside the Top 25 is unmapped, not dropped
    result2 = map_framework("cwe_top25", [_f(cwe="CWE-9999", owasp="")])
    assert result2.unmapped_findings == 1


def test_asvs_mapping_for_common_cwes():
    result = map_framework("owasp_asvs", [_f()])
    assert "V5.3" in result.controls  # CWE-89 -> V5.3


def test_nist_ssdf_by_scanner():
    result = map_framework("nist_ssdf", [_f(), _f(scanner="secret_scanner", cwe="", owasp="")])
    assert result.controls["PW.7"].count == 1
    assert result.controls["PO.5"].count == 1


def test_pci_and_iso_mappings():
    pci = map_framework("pci_dss", [_f()])
    assert "6.5.1" in pci.controls
    iso = map_framework("iso27001", [_f()])
    assert "A.8.28" in iso.controls


def test_cis_docker_mapping_by_rule_id():
    f = _f(rule_id="CONT-PRIVILEGED", cwe="CWE-250", owasp="", scanner="container_security")
    result = map_framework("cis_docker", [f])
    assert result.controls["5.25"].count == 1


def test_map_all_covers_every_framework():
    results = map_all([_f()])
    assert set(results) == set(compliance._FRAMEWORK_INFO)
    for result in results.values():
        d = to_dict(result)
        assert {"key", "name", "note", "mapped_findings", "unmapped_findings",
                "controls"} <= set(d)


def test_disclaimer_present():
    assert "NOT evidence of compliance" in DISCLAIMER
