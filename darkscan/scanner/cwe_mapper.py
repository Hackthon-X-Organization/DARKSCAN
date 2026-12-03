"""CWE intelligence.

Provides a small bundled description lookup for the CWE identifiers that
DARKSCAN's rules emit. We do NOT pretend to ship the full MITRE catalog; the
lookup returns "Not assigned" when the CWE is unknown.
"""

from __future__ import annotations

from typing import Dict, List, Optional

# Bundled CWE descriptions (a subset of MITRE CWE most relevant to our rules).
CWE_DESCRIPTIONS: Dict[str, str] = {
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    "CWE-95": "Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')",
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-295": "Improper Certificate Validation",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-321": "Use of Hard-coded Cryptographic Key",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-338": "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
    "CWE-367": "Time-of-check Time-of-use (TOCTOU) Race Condition",
    "CWE-377": "Insecure Temporary File",
    "CWE-396": "Declaration of Catch for Generic Exception",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-489": "Active Debug Code",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-532": "Insertion of Sensitive Information into Log File",
    "CWE-561": "Dead Code",
    "CWE-563": "Assignment to Variable without Use ('Unused Variable')",
    "CWE-570": "Expression is Always False",
    "CWE-617": "Reachable Assertion",
    "CWE-690": "NULL Pointer Dereference",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1004": "Sensitive Cookie Without 'HttpOnly' Flag",
    "CWE-1024": "Comparison of Incompatible Types",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1124": "Supplied XML File Includes External Entity Expansion",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-480": "Use of Incorrect Operator",
    "CWE-601": "URL Redirection to Untrusted Site ('Open Redirect')",
    "CWE-611": "Improper Restriction of XML External Entity Reference",
    "CWE-312": "Cleartext Storage of Sensitive Information",
}


def describe(cwe: str) -> str:
    if not cwe:
        return "Not assigned"
    cwe = cwe.strip()
    return CWE_DESCRIPTIONS.get(cwe, "Not assigned")


def reference(cwe: str) -> Optional[str]:
    if not cwe:
        return None
    num = cwe.replace("CWE-", "").strip()
    if not num.isdigit():
        return None
    return f"https://cwe.mitre.org/data/definitions/{num}.html"


def summarize(findings) -> List[Dict[str, object]]:
    """Group findings by CWE identifier."""
    out: Dict[str, Dict[str, object]] = {}
    for f in findings:
        if not f.cwe:
            continue
        e = out.setdefault(f.cwe, {
            "cwe": f.cwe,
            "description": describe(f.cwe),
            "count": 0,
            "files": set(),
            "severity": "informational",
        })
        e["count"] = int(e["count"]) + 1
        e["files"].add(f.file_path)
        rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}.get(
            f.severity.value if hasattr(f.severity, "value") else str(f.severity), 0
        )
        cur = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}.get(
            str(e["severity"]), 0
        )
        if rank > cur:
            e["severity"] = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
    for e in out.values():
        e["files"] = len(e["files"])  # type: ignore
    return list(out.values())
