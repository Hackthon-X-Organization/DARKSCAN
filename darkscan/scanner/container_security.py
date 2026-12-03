"""Container security analysis (additive in v1.1).

Static analysis of Dockerfiles (checks that do NOT duplicate the existing
VULN-DOCKER-* rules in :mod:`darkscan.scanner.vulnerability_detection`),
docker-compose files, and — optionally — container image scanning through
Trivy or Syft when those tools are installed (they are OPTIONAL: missing
tools degrade gracefully and never break a scan).

Every finding follows the unified Finding model with rule_id, CWE and
OWASP mapping.  Raw secrets are never embedded: values that look like
credentials are masked in snippets.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional

from darkscan.models import Finding
from darkscan.models import mask_secret
from darkscan.scanner.owasp_mapper import categorize
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()

SCANNER_NAME = "container_security"

FileHook = Optional[Callable[[Path, str], None]]

_DOCKERFILE_NAMES = {"dockerfile", "dockerfile.dev", "dockerfile.prod"}
_COMPOSE_NAMES = {
    "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml",
}


def _finding(
    rule_id: str,
    title: str,
    severity,
    confidence,
    path: Path,
    root: Path,
    line_no: int,
    snippet: str,
    cwe: str,
    owasp_key: str,
    desc: str,
    fix: str,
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
        language="docker" if "dockerfile" in path.name.lower() or path.name.lower().startswith("dockerfile") else "yaml",
        references=_references_for(cwe),
    )


def _references_for(cwe: str) -> List[str]:
    refs = {
        "CWE-250": ["https://cwe.mitre.org/data/definitions/250.html"],
        "CWE-494": ["https://cwe.mitre.org/data/definitions/494.html"],
        "CWE-798": ["https://cwe.mitre.org/data/definitions/798.html"],
        "CWE-16": ["https://cwe.mitre.org/data/definitions/16.html"],
        "CWE-77": ["https://cwe.mitre.org/data/definitions/77.html"],
        "CWE-1104": ["https://cwe.mitre.org/data/definitions/1104.html"],
        "CWE-269": ["https://cwe.mitre.org/data/definitions/269.html"],
    }
    return refs.get(cwe, [])


def _snippet_line(lines: List[str], idx: int) -> str:
    start = max(0, idx - 1)
    end = min(len(lines), idx + 2)
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))


# ---------------------------------------------------------------------------
# Dockerfile checks (non-duplicative with VULN-DOCKER-* in vulnerability_detection)
# ---------------------------------------------------------------------------

_RE_FROM = re.compile(r"^\s*FROM\s+(\S+)", re.MULTILINE)
_RE_RUN_SUDO = re.compile(r"^\s*RUN\s+.*\bsudo\b", re.MULTILINE)
_RE_PIPE_SH = re.compile(r"^\s*RUN\s+.*\b(curl|wget)\b[^&|]*\|\s*(ba)?sh", re.MULTILINE)
_RE_APT_CACHE = re.compile(r"^\s*RUN\s+.*apt-get\s+update(?![^&]*rm\s+-rf\s+/var/lib/apt/lists)", re.MULTILINE)
_RE_SECRET_ASSIGN = re.compile(
    r"^\s*(?:ENV|ARG)\s+([A-Za-z_0-9]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY)[A-Za-z_0-9]*)\s*[= ]\s*(\S+)\s*$",
    re.MULTILINE | re.IGNORECASE,
)
_RE_USER = re.compile(r"^\s*USER\s+\S+", re.MULTILINE)
_RE_UNPINNED_FROM = re.compile(r"^\s*FROM\s+[^\s:@]+:[^\s@]+$", re.MULTILINE)


def _check_dockerfile(path: Path, root: Path, text: str) -> List[Finding]:
    out: List[Finding] = []
    lines = text.splitlines()
    full = "\n".join(lines)

    # Unpinned / latest base images (distinct from the existing root-user rule)
    for m in re.finditer(r"^\s*FROM\s+(\S+)(\s+AS\s+(\S+))?\s*$", full, re.MULTILINE):
        image = m.group(1)
        base = image.split("@")[0]
        tag = base.split(":")[1] if ":" in base else ""
        line_no = full[: m.start()].count("\n") + 1
        if tag == "" or tag == "latest":
            out.append(_finding(
                "CONT-LATEST-TAG", "Unpinned container base image",
                "medium", "high", path, root, line_no,
                _snippet_line(lines, line_no - 1), "CWE-1104", "A06",
                f"The base image '{image}' uses no digest and either no explicit "
                "version tag or the floating 'latest' tag, so builds are not "
                "reproducible and silently pick up new (possibly vulnerable) code.",
                "Pin the base image to an immutable digest "
                "(FROM image@sha256:…) or at least an explicit version tag.",
            ))

    # curl/wget piped straight into a shell
    for m in _RE_PIPE_SH.finditer(full):
        line_no = full[: m.start()].count("\n") + 1
        out.append(_finding(
            "CONT-PIPE-SH", "Remote script piped into shell at build time",
            "high", "high", path, root, line_no,
            _snippet_line(lines, line_no - 1), "CWE-494", "A06",
            "A remote script is downloaded and executed by a shell during the "
            "image build without integrity verification. A compromised upstream "
            "source injects code into the image.",
            "Download with a pinned version, verify a checksum/signature, then "
            "execute the downloaded file.",
        ))

    # sudo inside RUN
    for m in _RE_RUN_SUDO.finditer(full):
        line_no = full[: m.start()].count("\n") + 1
        out.append(_finding(
            "CONT-SUDO", "sudo used inside Dockerfile RUN",
            "low", "medium", path, root, line_no,
            _snippet_line(lines, line_no - 1), "CWE-250", "A05",
            "sudo is typically absent in production containers and its presence "
            "hints at confusing privilege semantics.",
            "Run commands with the correct user directly; avoid sudo in images.",
        ))

    # Secrets in ENV/ARG (values masked — never persisted raw)
    for m in _RE_SECRET_ASSIGN.finditer(full):
        line_no = full[: m.start()].count("\n") + 1
        var, val = m.group(1), m.group(2)
        if val in ("${" + var + "}", "''", '""'):
            continue  # placeholder, not a secret
        masked_line = (lines[line_no - 1] if line_no <= len(lines) else "").replace(
            val, mask_secret(val)
        )
        out.append(_finding(
            "CONT-SECRET-ENV", "Potential credential baked into image metadata",
            "high", "medium", path, root, line_no,
            f"{line_no}: {masked_line}", "CWE-798", "A07",
            f"'{var}' is set via ENV/ARG with a literal value. ENV values are "
            "embedded in the image and readable via 'docker inspect' by anyone "
            "with image access.",
            "Inject secrets at runtime (mount a secret file, use an orchestrator "
            "secret) instead of baking them into the image.",
        ))

    # apt-get update without list cleanup
    for m in _RE_APT_CACHE.finditer(full):
        line_no = full[: m.start()].count("\n") + 1
        out.append(_finding(
            "CONT-APT-CACHE", "apt lists not cleaned after install",
            "low", "medium", path, root, line_no,
            _snippet_line(lines, line_no - 1), "CWE-16", "A05",
            "apt-get update without 'rm -rf /var/lib/apt/lists/*' leaves stale "
            "package indexes in the layer, enlarging the image and its attack "
            "surface.",
            "Combine 'apt-get update && apt-get install … && rm -rf /var/lib/apt/lists/*' "
            "in one RUN layer.",
        ))

    # No USER instruction at all (explicit USER root is covered by
    # VULN-DOCKER-ROOT-USER in vulnerability_detection — not duplicated here).
    if not _RE_USER.search(full):
        out.append(_finding(
            "CONT-NO-USER", "Container image has no USER instruction",
            "medium", "high", path, root, 1,
            lines[0] if lines else "", "CWE-250", "A05",
            "Without a USER instruction the container process runs as root "
            "(uid 0), increasing the impact of any container escape.",
            "Create a dedicated user and switch to it with USER before the "
            "entrypoint.",
        ))

    return out


# ---------------------------------------------------------------------------
# docker-compose checks
# ---------------------------------------------------------------------------


def _parse_yaml_mapping(text: str) -> Optional[dict]:
    """Best-effort YAML parse; returns None when PyYAML is unavailable or the
    document is not a mapping (regex fallbacks below stay functional)."""
    try:
        import yaml  # optional dependency

        data = yaml.safe_load(text)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _iter_services(data: dict) -> Dict[str, dict]:
    svcs = data.get("services")
    if isinstance(svcs, dict):
        return {k: v for k, v in svcs.items() if isinstance(v, dict)}
    return {}


def _check_compose(path: Path, root: Path, text: str) -> List[Finding]:
    out: List[Finding] = []
    data = _parse_yaml_mapping(text)
    lines = text.splitlines()

    def _line_of(needle: str) -> int:
        for i, ln in enumerate(lines):
            if needle in ln:
                return i + 1
        return 1

    if data is not None:
        for name, svc in _iter_services(data).items():
            if svc.get("privileged") is True:
                out.append(_finding(
                    "CONT-PRIVILEGED", "Service runs with privileged: true",
                    "high", "high", path, root, _line_of("privileged"),
                    f"services.{name}: privileged: true", "CWE-250", "A05",
                    f"Service '{name}' gets full root privileges on the host "
                    "kernel, effectively removing the container isolation "
                    "boundary.",
                    "Remove privileged: true; add only the specific capabilities "
                    "required (cap_add).",
                ))
            for flag, title in (("network_mode", "host"), ("pid", "host"), ("ipc", "host")):
                if str(svc.get(flag, "")).lower() == "host":
                    out.append(_finding(
                        f"CONT-HOST-{flag.upper().replace('_MODE','MODE')}",
                        f"Service shares the host {flag} namespace",
                        "medium", "high", path, root, _line_of(flag),
                        f"services.{name}: {flag}: host", "CWE-250", "A05",
                        f"Service '{name}' shares the host {flag} with the "
                        "container host, weakening isolation.",
                        "Use isolated namespaces unless a very specific runtime "
                        "requirement forces sharing.",
                    ))
            mounts = svc.get("volumes") or []
            for mnt in mounts:
                spec = mnt if isinstance(mnt, str) else json.dumps(mnt)
                if "/var/run/docker.sock" in str(spec):
                    out.append(_finding(
                        "CONT-DOCKER-SOCK", "Docker control socket mounted into container",
                        "critical", "high", path, root, _line_of("docker.sock"),
                        f"services.{name}: volumes: {str(spec)[:120]}", "CWE-269", "A05",
                        f"Service '{name}' can talk to the Docker daemon on the "
                        "host, which is equivalent to root access on the host.",
                        "Remove the socket mount; use a scoped proxy API or rootless "
                        "docker if container management is really needed.",
                    ))
            if svc.get("user") in ("root", 0, "0"):
                out.append(_finding(
                    "CONT-COMPOSE-ROOT", "Service explicitly runs as root",
                    "medium", "high", path, root, _line_of("user"),
                    f"services.{name}: user: root", "CWE-250", "A05",
                    f"Service '{name}' is configured to run as uid 0.",
                    "Run as a dedicated non-root user (user: \"1000:1000\").",
                ))
            caps = svc.get("cap_add")
            if isinstance(caps, list) and "ALL" in caps:
                out.append(_finding(
                    "CONT-CAP-ALL", "All Linux capabilities granted (cap_add: ALL)",
                    "high", "high", path, root, _line_of("cap_add"),
                    f"services.{name}: cap_add: ALL", "CWE-250", "A05",
                    f"Service '{name}' receives every capability, defeating the "
                    "container privilege boundary.",
                    "Grant only the individual capabilities the service needs.",
                ))
    else:
        # Regex fallback when YAML is unavailable: catch the highest-impact flags.
        if re.search(r"privileged\s*:\s*true", text):
            out.append(_finding(
                "CONT-PRIVILEGED", "Service runs with privileged: true",
                "high", "medium", path, root, _line_of("privileged"),
                "privileged: true", "CWE-250", "A05",
                "The compose file grants full host privileges to a service "
                "(regex-based check; install PyYAML for precise analysis).",
                "Remove privileged: true; add only required capabilities.",
            ))
        if "/var/run/docker.sock" in text:
            out.append(_finding(
                "CONT-DOCKER-SOCK", "Docker control socket mounted into container",
                "critical", "medium", path, root, _line_of("docker.sock"),
                "/var/run/docker.sock", "CWE-269", "A05",
                "The compose file mounts the Docker control socket (regex-based "
                "check; install PyYAML for precise analysis).",
                "Remove the socket mount.",
            ))
    return out


# ---------------------------------------------------------------------------
# analyze() — pipeline engine entry point
# ---------------------------------------------------------------------------


def _is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name in _DOCKERFILE_NAMES or name.startswith("dockerfile")


def analyze(
    files: List[Path],
    root: Path,
    settings=None,
    deep: bool = True,
    on_file: FileHook = None,
) -> List[Finding]:
    """Static container security checks over the discovered file set."""
    findings: List[Finding] = []
    dockerfiles = [p for p in files if _is_dockerfile(p)]
    composes = [p for p in files if p.name.lower() in _COMPOSE_NAMES]

    for path in dockerfiles + composes:
        if on_file:
            on_file(path, "ok")
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            if on_file:
                on_file(path, "failed")
            log.warning("container check could not read %s: %s", path, exc)
            continue
        try:
            if _is_dockerfile(path):
                findings.extend(_check_dockerfile(path, root, text))
            else:
                findings.extend(_check_compose(path, root, text))
        except Exception as exc:  # never fail the scan on one file
            log.warning("container check failed for %s: %s", path, exc)

    # Optional Trivy image scan is available through the dedicated GUI page
    # (it needs an image name, not the source tree) — see trivy_image_scan().
    return findings


# ---------------------------------------------------------------------------
# Optional external image scanners (gracefully unavailable)
# ---------------------------------------------------------------------------


def trivy_image_scan(image: str, timeout: int = 300) -> Dict[str, object]:
    """Run ``trivy image --format json`` if Trivy is installed.

    Returns {"available": bool, "reason": str, "findings": [Finding-dict],
    "status": str}.  Never raises.  Findings are returned as plain dicts so
    the caller (GUI) can persist or display them.
    """
    if not which("trivy"):
        return {"available": False, "reason": "Trivy is not installed (apt install trivy)",
                "findings": [], "status": "unavailable"}
    rc, stdout, stderr = run_subprocess(
        ["trivy", "image", "--quiet", "--format", "json", image],
        timeout=timeout,
    )
    if rc != 0:
        return {"available": True, "reason": f"trivy exited with rc={rc}: {stderr[:200]}",
                "findings": [], "status": "error"}
    try:
        data = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return {"available": True, "reason": "unparseable trivy output",
                "findings": [], "status": "error"}
    findings: List[dict] = []
    for result in data.get("Results", []):
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities") or []:
            findings.append({
                "title": f"{vuln.get('VulnerID','')}: {vuln.get('PkgName','')}",
                "severity": (vuln.get("Severity") or "UNKNOWN").lower(),
                "description": (vuln.get("Title") or "")[:300],
                "package": vuln.get("PkgName", ""),
                "installed_version": vuln.get("InstalledVersion", ""),
                "fixed_version": ", ".join(vuln.get("FixedVersion") or []) if isinstance(vuln.get("FixedVersion"), list) else (vuln.get("FixedVersion") or ""),
                "target": target,
                "scanner": "trivy",
            })
    return {"available": True, "reason": "", "findings": findings, "status": "ok"}


def syft_sbom(image: str, timeout: int = 240) -> Dict[str, object]:
    """Generate a Syft SBOM for an image (optional integration)."""
    if not which("syft"):
        return {"available": False, "reason": "Syft is not installed (curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin)",
                "packages": [], "status": "unavailable"}
    rc, stdout, stderr = run_subprocess(
        ["syft", image, "-o", "cyclonedx-json"], timeout=timeout,
    )
    if rc != 0:
        return {"available": True, "reason": f"syft exited rc={rc}: {stderr[:200]}",
                "packages": [], "status": "error"}
    try:
        data = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return {"available": True, "reason": "unparseable syft output",
                "packages": [], "status": "error"}
    components = data.get("components") or []
    packages = [
        {"name": c.get("name", ""), "version": c.get("version", ""), "type": c.get("type", "")}
        for c in components
    ]
    return {"available": True, "reason": "", "packages": packages, "status": "ok"}
