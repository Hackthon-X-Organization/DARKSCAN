"""Regression tests: AI verification classification + remediation plan (v1.1)."""

from darkscan import ai_assist
from darkscan.models import DependencyFinding, Finding


def test_taint_high_confidence_is_confirmed():
    f = Finding(title="SQL injection", description="d", file_path="a.py", line_number=5,
                severity="critical", confidence="high", scanner="taint_analysis",
                cwe="CWE-89")
    result = ai_assist.verify_finding(f)
    assert result["level"] == "confirmed_deterministic"
    assert "not proof" in result["rationale"]


def test_other_high_confidence_is_strongly_supported():
    f = Finding(title="Weak crypto", description="d", file_path="a.py", line_number=5,
                severity="medium", confidence="high", scanner="vulnerability_detection",
                cwe="CWE-327")
    assert ai_assist.verify_finding(f)["level"] == "strongly_supported"


def test_false_positive_status_is_respected():
    f = Finding(title="X", description="d", file_path="a.py", line_number=5,
                severity="high", confidence="high", scanner="vulnerability_detection")
    f.status = ai_assist and __import__("darkscan.models", fromlist=["FindingStatus"]).FindingStatus.FALSE_POSITIVE
    assert ai_assist.verify_finding(f)["level"] == "likely_false_positive"


def test_informational_is_insufficient_evidence():
    f = Finding(title="Note", description="d", file_path="a.py", line_number=5,
                severity="informational", confidence="low", scanner="static_analysis")
    assert ai_assist.verify_finding(f)["level"] == "insufficient_evidence"


def test_low_confidence_is_potential():
    f = Finding(title="Possible", description="d", file_path="a.py", line_number=5,
                severity="medium", confidence="low", scanner="vulnerability_detection",
                cwe="CWE-79")
    assert ai_assist.verify_finding(f)["level"] == "potential_vulnerability"


def test_dependency_reachability_feeds_verification():
    dep = DependencyFinding(title="vuln", description="d", file_path="req.txt",
                            severity="high", confidence="high", package="flask",
                            reachable="no", reachability_evidence="not imported")
    result = ai_assist.verify_finding(dep)
    assert "not imported anywhere" in result["rationale"]


def test_remediation_plan_orders_by_priority_and_flags_approval():
    findings = [
        Finding(title="Low sev", description="d", file_path="a.py", line_number=1,
                severity="low", confidence="low", scanner="static_analysis"),
        Finding(title="Critical taint", description="d", file_path="b.py", line_number=9,
                severity="critical", confidence="high", scanner="taint_analysis",
                cwe="CWE-89", remediation="Use parameterized queries."),
        DependencyFinding(title="Old django", description="d", file_path="req.txt",
                          severity="high", confidence="high", package="django",
                          installed_version="2.1", fixed_version="4.2"),
    ]
    record = {"project_name": "demo"}
    plan = ai_assist.remediation_plan(record, findings)
    assert len(plan) == 3
    # P1 (critical taint, exploitable CWE, deterministic evidence) first
    assert plan[0]["finding"] == "Critical taint"
    first = plan[0]
    assert first["workflow"][0] == "detect"
    assert first["workflow"][-1] == "rescan"
    assert first["requires_human_approval"] is True
    assert first["auto_applied"] is False
    # Dependency upgrade recommendation included
    dep_step = next(s for s in plan if "django" in s["finding"].lower())
    assert "4.2" in dep_step["recommended_fix"]


def test_plan_text_renders_workflow():
    findings = [Finding(title="T", description="d", file_path="a.py", line_number=1,
                        severity="high", confidence="high",
                        remediation="Fix it.")]
    text = ai_assist.plan_text({"project_name": "p"}, findings)
    assert "detect" in text and "rescan" in text
    assert "human approval" in text
