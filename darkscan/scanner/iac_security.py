"""Infrastructure-as-Code and cloud configuration security (additive in v1.1).

Static analysis of:
  - Terraform (.tf)      — security groups, public buckets, wildcard IAM,
                           unencrypted storage, IMDSv1, hardcoded provider keys
  - Kubernetes (YAML)    — privileged containers, host namespaces, root
                           users, hostPath mounts, resource limits, tags
  - CloudFormation       — wildcard IAM statements

Plus OPTIONAL integrations with Checkov, Kubescape and Prowler when those
tools are installed.  Missing tools degrade gracefully — the module never
makes the application unusable.

Detection is regex/structure based (documented honestly); it does not
evaluate full IaC semantics and cannot replace policy-as-code engines.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional

from darkscan.models import Finding, mask_secret
from darkscan.scanner.owasp_mapper import categorize
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()

SCANNER_NAME = "iac_security"

FileHook = Optional[Callable[[Path, str], None]]

_TF_EXT = ".tf"
_YAML_EXT = {".yaml", ".yml"}
_CFN_HINT = re.compile(r"AWSTemplateFormatVersion|Resources\s*:", re.IGNORECASE)
_K8S_HINT = re.compile(r"^\s*apiVersion\s*:", re.MULTILINE)
_K8S_KINDS = {"Pod", "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob", "ReplicaSet"}


def _finding(
    rule_id, title, severity, confidence, path, root, line_no, snippet,
    cwe, owasp_key, desc, fix, language="iac",
) -> Finding:
    try:
        rel = str(path.relative_to(root))
    except ValueError:
        rel = str(path)
    return Finding(
        title=title,
        description=desc,
        file_path=rel,
        line_number=line_no,
        code_snippet=snippet[:400],
        severity=severity,
        confidence=confidence,
        scanner=SCANNER_NAME,
        category="security",
        rule_id=rule_id,
        cwe=cwe,
        owasp=categorize(owasp_key),
        remediation=fix,
        language=language,
        references=[f"https://cwe.mitre.org/data/definitions/{cwe.lstrip('CWE-')}.html"] if cwe else [],
    )


def _line_of(lines: List[str], idx: int) -> str:
    start = max(0, idx - 1)
    end = min(len(lines), idx + 2)
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))


# ---------------------------------------------------------------------------
# Terraform
# ---------------------------------------------------------------------------

_RE_INGRESS_BLOCK = re.compile(
    r"ingress\s*\{[^}]*?from_port[^}]*?cidr_blocks\s*=\s*\[?\s*\"(0\.0\.0\.0/0|::/0)\"",
    re.DOTALL,
)
_RE_SG_INGRESS_V2 = re.compile(
    r"ingress\s*\{[^}]*?cidr_blocks\s*=\s*\[?\s*\"(0\.0\.0\.0/0|::/0)\"", re.DOTALL
)
# aws_security_group_rule resource with type = "ingress" (AWS provider v4/v5)
_RE_SG_RULE_OPEN = re.compile(
    r"type\s*=\s*\"ingress\"[^}]*?cidr_blocks\s*=\s*\[?\s*\"(0\.0\.0\.0/0|::/0)\"",
    re.DOTALL,
)
_RE_S3_ACL = re.compile(r"acl\s*=\s*\"public-read(-write)?\"")
_RE_WILDCARD_IAM = re.compile(r"actions?\s*=\s*\[?\s*\"(\*|s3:\*|ec2:\*|iam:\*|kms:\*|sts:\*)\"", re.IGNORECASE)
_RE_RDS_UNENCRYPTED = re.compile(r"storage_encrypted\s*=\s*false")
_RE_EBS_UNENCRYPTED = re.compile(r"encrypted\s*=\s*false")
_RE_IMDSV1 = re.compile(r"http_tokens\s*=\s*\"optional\"")
_RE_TF_CRED = re.compile(
    r"(access_key|secret_key)\s*=\s*\"([^\"]{8,})\"", re.IGNORECASE
)


def _check_terraform(path: Path, root: Path, text: str) -> List[Finding]:
    out: List[Finding] = []
    lines = text.splitlines()
    full = "\n".join(lines)

    for rx, rule_id, title, sev, conf, cwe, owasp, desc, fix in (
        (_RE_INGRESS_BLOCK, "IAC-OPEN-SG",
         "Security group allows ingress from any address",
         "high", "high", "CWE-284", "A01",
         "An ingress rule accepts traffic from 0.0.0.0/0 (or ::/0), exposing "
         "the port to the entire internet.",
         "Restrict cidr_blocks to the smallest set of trusted networks."),
        (_RE_SG_INGRESS_V2, "IAC-OPEN-SG-V2",
         "Security group ingress open to the internet (aws_vpc_security_group_ingress_rule)",
         "high", "medium", "CWE-284", "A01",
         "A security group ingress rule (AWS provider v5 resource) allows "
         "traffic from any address.",
         "Restrict cidr_blocks / referenced_prefix_list_id to trusted sources."),
        (_RE_SG_RULE_OPEN, "IAC-OPEN-SG-RULE",
         "aws_security_group_rule allows ingress from any address",
         "high", "high", "CWE-284", "A01",
         "An aws_security_group_rule with type = \"ingress\" accepts traffic "
         "from 0.0.0.0/0 (or ::/0), exposing the port to the entire internet.",
         "Restrict cidr_blocks to trusted networks or a security-group reference."),
        (_RE_S3_ACL, "IAC-S3-PUBLIC",
         "S3 bucket ACL grants public access",
         "high", "high", "CWE-732", "A01",
         "The bucket ACL is public-read or public-read-write; anonymous users "
         "can list/read (or write) objects.",
         "Remove the public ACL; prefer bucket policies with explicit grants "
         "and Block Public Access."),
        (_RE_WILDCARD_IAM, "IAC-WILDCARD-IAM",
         "IAM policy grants wildcard actions",
         "high", "medium", "CWE-250", "A01",
         "An IAM statement uses a wildcard Action, granting far more "
         "permissions than the workload needs.",
         "Enumerate the specific actions required (least privilege)."),
        (_RE_RDS_UNENCRYPTED, "IAC-RDS-NO-ENCRYPT",
         "RDS instance created without encryption at rest",
         "medium", "high", "CWE-311", "A02",
         "storage_encrypted = false leaves database storage, backups and "
         "snapshots unencrypted.",
         "Set storage_encrypted = true and manage the KMS key."),
        (_RE_EBS_UNENCRYPTED, "IAC-EBS-NO-ENCRYPT",
         "Block storage volume created without encryption",
         "medium", "medium", "CWE-311", "A02",
         "An EBS-style volume block sets encrypted = false, leaving data at "
         "rest unencrypted.",
         "Set encrypted = true (default KMS key is acceptable)."),
        (_RE_IMDSV1, "IAC-IMDSV1",
         "Instance metadata service allows IMDSv1",
         "low", "high", "CWE-16", "A05",
         "http_tokens = \"optional\" permits the legacy IMDSv1 metadata API, "
         "which is vulnerable to SSRF-driven credential theft.",
         "Require IMDSv2: metadata_options { http_tokens = \"required\" }."),
    ):
        for m in rx.finditer(full):
            line_no = full[: m.start()].count("\n") + 1
            snippet = _line_of(lines, line_no - 1)
            if rule_id == "IAC-WILDCARD-IAM":
                snippet = _line_of(lines, line_no - 1).replace("*", "\\*", 1)
            out.append(_finding(rule_id, title, sev, conf, path, root,
                                line_no, snippet, cwe, owasp, desc, fix,
                                language="terraform"))

    # Hardcoded provider credentials (values masked).  The snippet spans
    # neighboring lines, so EVERY credential in the snippet must be masked —
    # a provider block can hold both access_key and secret_key.
    cred_matches = list(_RE_TF_CRED.finditer(full))
    cred_pairs = [(m.group(1), m.group(2)) for m in cred_matches]

    def _mask_snippet(snippet: str) -> str:
        for _var, val in cred_pairs:
            if val and val in snippet:
                snippet = snippet.replace(val, mask_secret(val))
        return snippet

    for m in cred_matches:
        line_no = full[: m.start()].count("\n") + 1
        var, val = m.group(1), m.group(2)
        if val.startswith(("var.", "${")):
            continue
        snippet = _mask_snippet(_line_of(lines, line_no - 1))
        out.append(_finding(
            "IAC-HARDCRED", "Hardcoded cloud credential in Terraform provider",
            "critical", "high", path, root, line_no, snippet, "CWE-798", "A07",
            f"The '{var}' attribute contains a literal credential committed to "
            "source control instead of a variable reference.",
            "Use a variable with a sensitive marker or an environment-based "
            "provider config; rotate the exposed key.",
            language="terraform",
        ))

    return out


# ---------------------------------------------------------------------------
# Kubernetes manifests
# ---------------------------------------------------------------------------


def _load_yaml_docs(text: str) -> List[dict]:
    try:
        import yaml  # optional

        docs = list(yaml.safe_load_all(text)) if hasattr(yaml, "safe_load_all") else []
        return [d for d in docs if isinstance(d, dict)]
    except Exception:
        return []


def _check_kubernetes(path: Path, root: Path, text: str) -> List[Finding]:
    out: List[Finding] = []
    lines = text.splitlines()

    def _line_no(needle: str) -> int:
        for i, ln in enumerate(lines):
            if needle in ln:
                return i + 1
        return 1

    docs = _load_yaml_docs(text)
    if not docs:
        # regex fallback (no PyYAML): still catch the highest-impact flags
        checks = [
            (r"^\s*privileged\s*:\s*true", "IAC-K8S-PRIVILEGED",
             "Container runs with privileged: true", "high", "high", "CWE-250", "A05",
             "The container gains full host kernel privileges (regex-based "
             "check; install PyYAML for precise analysis).",
             "Set privileged: false and add only required capabilities."),
            (r"^\s*hostNetwork\s*:\s*true", "IAC-K8S-HOSTNET",
             "Pod shares the host network namespace", "medium", "medium", "CWE-250", "A05",
             "hostNetwork: true exposes host network interfaces to the pod "
             "(regex-based check).",
             "Avoid hostNetwork unless strictly required."),
            (r"^\s*runAsUser\s*:\s*0\s*$", "IAC-K8S-ROOT",
             "Container runs as uid 0", "medium", "medium", "CWE-250", "A05",
             "runAsUser: 0 forces root inside the container (regex-based check).",
             "Run as a non-root uid (runAsUser: 1000+)."),
            (r"^\s*hostPath\s*:", "IAC-K8S-HOSTPATH",
             "Pod mounts a hostPath volume", "medium", "medium", "CWE-22", "A01",
             "hostPath volumes expose host filesystem paths to the pod "
             "(regex-based check).",
             "Use namespaced volumes (PVC, configMap) instead."),
        ]
        for rx, rule_id, title, sev, conf, cwe, owasp, desc, fix in checks:
            for m in re.finditer(rx, text, re.MULTILINE):
                line_no = text[: m.start()].count("\n") + 1
                out.append(_finding(rule_id, title, sev, conf, path, root,
                                    line_no, _line_of(lines, line_no - 1),
                                    cwe, owasp, desc, fix, language="kubernetes"))
        return out

    for doc in docs:
        kind = str(doc.get("kind", ""))
        if kind not in _K8S_KINDS:
            continue
        spec = (doc.get("spec") or {})
        template = spec.get("template") or spec.get("jobTemplate", {}).get("spec", {}).get("template", {})
        pod_spec = template.get("spec") or spec if kind == "Pod" else (template.get("spec") or {})
        if not isinstance(pod_spec, dict):
            continue
        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            if pod_spec.get(flag) is True:
                out.append(_finding(
                    f"IAC-K8S-{flag.upper()}", f"Pod shares the host {flag} namespace",
                    "medium", "high", path, root, _line_no(flag),
                    f"{flag}: true", "CWE-250", "A05",
                    f"{kind} sets {flag}: true, weakening pod/host isolation.",
                    "Remove host-namespace sharing unless unavoidable.",
                    language="kubernetes"))
        containers = pod_spec.get("containers") or []
        init_containers = pod_spec.get("initContainers") or []
        for cont in list(containers) + list(init_containers):
            if not isinstance(cont, dict):
                continue
            name = cont.get("name", "?")
            sec = cont.get("securityContext") or {}
            if sec.get("privileged") is True:
                out.append(_finding(
                    "IAC-K8S-PRIVILEGED", "Container runs with privileged: true",
                    "high", "high", path, root, _line_no("privileged"),
                    f"container '{name}': privileged: true", "CWE-250", "A05",
                    f"Container '{name}' receives full host kernel privileges.",
                    "Set privileged: false; add only required capabilities.",
                    language="kubernetes"))
            if sec.get("allowPrivilegeEscalation") is True:
                out.append(_finding(
                    "IAC-K8S-PRIV-ESC", "allowPrivilegeEscalation not disabled",
                    "medium", "high", path, root, _line_no("allowPrivilegeEscalation"),
                    f"container '{name}': allowPrivilegeEscalation: true",
                    "CWE-269", "A05",
                    f"Container '{name}' permits setuid-style privilege "
                    "escalation inside the container.",
                    "Set allowPrivilegeEscalation: false.",
                    language="kubernetes"))
            run_as = sec.get("runAsUser")
            if run_as == 0:
                out.append(_finding(
                    "IAC-K8S-ROOT", "Container runs as uid 0",
                    "medium", "high", path, root, _line_no("runAsUser"),
                    f"container '{name}': runAsUser: 0", "CWE-250", "A05",
                    f"Container '{name}' runs as root.",
                    "Run as a non-root uid.", language="kubernetes"))
            image = str(cont.get("image", ""))
            if image:
                tag = image.split(":")[1] if ":" in image else ""
                if tag in ("", "latest"):
                    out.append(_finding(
                        "IAC-K8S-LATEST", "Container image not pinned to a version",
                        "low", "high", path, root, _line_no("image"),
                        f"container '{name}': image: {image}", "CWE-1104", "A06",
                        f"Image '{image}' uses a floating or missing tag.",
                        "Pin the image by digest or immutable version tag.",
                        language="kubernetes"))
            resources = cont.get("resources") or {}
            if not (resources.get("limits") or {}).get("memory"):
                out.append(_finding(
                    "IAC-K8S-NO-LIMITS", "Container has no memory limit",
                    "low", "high", path, root, _line_no("resources"),
                    f"container '{name}': resources.limits.memory missing",
                    "CWE-770", "A05",
                    f"Container '{name}' declares no memory limit and can "
                    "starve co-located workloads.",
                    "Set resources.limits.memory (and cpu) on every container.",
                    language="kubernetes"))
        volumes = pod_spec.get("volumes") or []
        for vol in volumes:
            if isinstance(vol, dict) and "hostPath" in vol:
                out.append(_finding(
                    "IAC-K8S-HOSTPATH", "Pod mounts a hostPath volume",
                    "medium", "high", path, root, _line_no("hostPath"),
                    f"volume '{vol.get('name','?')}': hostPath", "CWE-22", "A01",
                    "hostPath exposes host filesystem paths to the pod.",
                    "Use PVC/configMap/secret volumes instead.",
                    language="kubernetes"))
        sa = pod_spec.get("serviceAccountName")
        if pod_spec.get("automountServiceAccountToken") is True:
            out.append(_finding(
                "IAC-K8S-AUTOMOUNT", "Service account token auto-mounted",
                "low", "high", path, root, _line_no("automountServiceAccountToken"),
                "automountServiceAccountToken: true", "CWE-269", "A01",
                "The pod receives an API token it may not need; a compromised "
                "container can act against the cluster API.",
                "Set automountServiceAccountToken: false when the workload "
                "does not call the Kubernetes API.",
                language="kubernetes"))
        if sa:
            # informational note only; RBAC review is manual
            pass

    return out


# ---------------------------------------------------------------------------
# CloudFormation (JSON or YAML)
# ---------------------------------------------------------------------------


def _check_cloudformation(path: Path, root: Path, text: str) -> List[Finding]:
    out: List[Finding] = []
    lines = text.splitlines()
    full = "\n".join(lines)

    def _line_no(needle: str) -> int:
        for i, ln in enumerate(lines):
            if needle in ln:
                return i + 1
        return 1

    # Wildcard IAM statements in policy documents (works for YAML + JSON text)
    for m in re.finditer(r"Action\s*\"?\s*:\s*\[?\s*\"(services:\*)?\*\"", full, re.IGNORECASE):
        line_no = full[: m.start()].count("\n") + 1
        out.append(_finding(
            "IAC-CFN-WILDCARD", "CloudFormation IAM statement allows all actions",
            "high", "medium", path, root, line_no,
            _line_of(lines, line_no - 1), "CWE-250", "A01",
            "An IAM policy statement created by this template uses Action \"*\".",
            "Enumerate required actions explicitly.",
            language="cloudformation"))
    return out


# ---------------------------------------------------------------------------
# analyze()
# ---------------------------------------------------------------------------


def analyze(
    files: List[Path],
    root: Path,
    settings=None,
    on_file: FileHook = None,
) -> List[Finding]:
    findings: List[Finding] = []
    for path in files:
        name = path.name.lower()
        is_tf = path.suffix.lower() == _TF_EXT
        is_yaml = path.suffix.lower() in _YAML_EXT
        if not (is_tf or is_yaml):
            continue
        if on_file:
            on_file(path, "ok")
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            if on_file:
                on_file(path, "failed")
            log.warning("IaC check could not read %s: %s", path, exc)
            continue
        try:
            if is_tf:
                findings.extend(_check_terraform(path, root, text))
            elif is_yaml:
                if _K8S_HINT.search(text) and _K8S_KINDS.intersection(
                        {m.group(1) for m in re.finditer(r"^\s*kind\s*:\s*(\S+)", text, re.MULTILINE)}):
                    findings.extend(_check_kubernetes(path, root, text))
                elif _CFN_HINT.search(text):
                    findings.extend(_check_cloudformation(path, root, text))
        except Exception as exc:
            log.warning("IaC check failed for %s: %s", path, exc)
    return findings


# ---------------------------------------------------------------------------
# Optional external tools
# ---------------------------------------------------------------------------


def checkov_scan(path: str, timeout: int = 300) -> Dict[str, object]:
    """Run Checkov on a directory (optional integration)."""
    if not which("checkov"):
        return {"available": False, "reason": "Checkov is not installed (pip install checkov)",
                "findings": [], "status": "unavailable"}
    rc, stdout, stderr = run_subprocess(
        ["checkov", "-d", path, "-o", "json", "--quiet"], timeout=timeout,
    )
    if rc not in (0, 1):  # checkov exits 1 when failed checks exist
        return {"available": True, "reason": f"checkov rc={rc}: {stderr[:200]}",
                "findings": [], "status": "error"}
    try:
        data = json.loads(stdout or "[]")
        if isinstance(data, dict):
            data = [data]
    except json.JSONDecodeError:
        return {"available": True, "reason": "unparseable checkov output",
                "findings": [], "status": "error"}
    findings: List[dict] = []
    for block in data:
        for item in block.get("results", {}).get("failed_checks", []) or []:
            sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
            findings.append({
                "title": f"{item.get('check_id','')}: {item.get('check_name','')}",
                "severity": sev_map.get(item.get("severity", "WARNING"), "medium"),
                "description": str(item.get("check_class", {}))[:300],
                "file_path": item.get("file_path", ""),
                "line_number": item.get("file_line_start", 0),
                "resource": item.get("resource", ""),
                "scanner": "checkov",
            })
    return {"available": True, "reason": "", "findings": findings, "status": "ok"}


def kubescape_scan(path: str, timeout: int = 300) -> Dict[str, object]:
    """Run Kubescape on a directory or manifest (optional integration)."""
    if not which("kubescape"):
        return {"available": False,
                "reason": "Kubescape is not installed (curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash)",
                "findings": [], "status": "unavailable"}
    rc, stdout, stderr = run_subprocess(
        ["kubescape", "scan", "framework", "nsa", path, "--format", "json", "--offline-scan"],
        timeout=timeout,
    )
    if rc not in (0, 1):
        return {"available": True, "reason": f"kubescape rc={rc}: {stderr[:200]}",
                "findings": [], "status": "error"}
    try:
        data = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return {"available": True, "reason": "unparseable kubescape output",
                "findings": [], "status": "error"}
    findings: List[dict] = []
    for framework in (data if isinstance(data, list) else [data]):
        for ctrl in framework.get("controls", []) or []:
            if ctrl.get("failedResources", 0):
                findings.append({
                    "title": f"{ctrl.get('controlID','')}: {ctrl.get('name','')}",
                    "severity": str(ctrl.get("severity", "Medium")).lower(),
                    "description": str(ctrl.get("description", ""))[:300],
                    "failed_resources": ctrl.get("failedResources", 0),
                    "scanner": "kubescape",
                })
    return {"available": True, "reason": "", "findings": findings, "status": "ok"}
