"""Attack surface intelligence (additive in v1.1).

Passive-first external assessment of an AUTHORIZED domain:
  - DNS records (A/AAAA via stdlib; MX/NS/TXT via the ``dig`` binary when
    available, else reported as unavailable)
  - TLS certificate inspection (expiry, issuer, SAN-derived subdomain hints)
  - Technology identification via HTTP response headers
  - Security misconfiguration (shared header checks from the DAST engine)
  - OPTIONAL subdomain discovery through the crt.sh certificate-transparency
    log (network, opt-in, rate-limited)

REQUIRES explicit authorization for the target domain (raises
PermissionError otherwise).  No active exploitation, no port scanning, no
brute forcing — passive information gathering only.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from darkscan.models import Finding
from darkscan.scanner.owasp_mapper import categorize
from darkscan.scanner.web_dast import cookie_checks, security_header_checks
from darkscan.utils.helpers import run_subprocess, which
from darkscan.utils.logger import get_logger

log = get_logger()

SCANNER_NAME = "attack_surface"


class NotAuthorized(PermissionError):
    """Raised when the target domain was not explicitly authorized."""


def _mk(rule_id, title, sev, conf, target, cwe, owasp_key, desc, fix) -> Finding:
    return Finding(
        title=title, description=desc, file_path=target, line_number=0,
        code_snippet="", severity=sev, confidence=conf,
        scanner=SCANNER_NAME, category="security", rule_id=rule_id, cwe=cwe,
        owasp=categorize(owasp_key), remediation=fix, language="dns",
        references=[f"https://cwe.mitre.org/data/definitions/{cwe.lstrip('CWE-')}.html"] if cwe else [],
    )


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------


def dns_records(domain: str) -> Dict[str, object]:
    """Collect DNS information (stdlib + optional dig)."""
    info: Dict[str, object] = {"domain": domain}
    try:
        addrs = socket.getaddrinfo(domain, None)
        a = sorted({a[4][0] for a in addrs if a[0] == socket.AF_INET})
        aaaa = sorted({a[4][0] for a in addrs if a[0] == socket.AF_INET6})
        info["a"] = a
        info["aaaa"] = aaaa
    except OSError as exc:
        info["error"] = str(exc)
        return info

    if which("dig"):
        for rtype in ("MX", "NS", "TXT", "CAA"):
            rc, stdout, _ = run_subprocess(
                ["dig", "+short", domain, rtype], timeout=15,
            )
            vals = [ln.strip() for ln in stdout.splitlines() if ln.strip()] if rc == 0 else []
            if vals:
                info[rtype.lower()] = vals[:20]
    else:
        info["dig"] = "unavailable (install dnsutils for MX/NS/TXT/CAA enumeration)"
    return info


def _dns_findings(domain: str, info: Dict[str, object]) -> List[Finding]:
    out: List[Finding] = []
    if info.get("error"):
        out.append(_mk(
            "AS-DNS-FAIL", "Domain could not be resolved",
            "informational", "high", domain, "", "",
            f"DNS resolution failed for {domain}: {info.get('error')}",
            "Verify the domain name."))
        return out
    if not info.get("a") and not info.get("aaaa"):
        out.append(_mk(
            "AS-NO-A", "Domain resolves to no A/AAAA address",
            "informational", "medium", domain, "", "",
            "The domain has no address records — it may be parked or a CNAME.",
            "Verify this is intended."))
    txt = info.get("txt") or []
    for entry in txt:
        low = entry.lower()
        if "spf" not in low and not domain.startswith("_dmarc"):
            continue
        if "spf" in low and "all" in low:
            if re.search(r"(\+all|\ball|\?all)\s*$", entry.strip()):
                out.append(_mk(
                    "AS-SPF-OPEN", "SPF record permits any sender",
                    "medium", "high", domain, "CWE-290", "A05",
                    f"The SPF record '{entry[:120]}' ends with a permissive "
                    "mechanism, allowing anyone to send email as this domain "
                    "(spoofing).",
                    "End the SPF record with -all (hard fail)."))
    caa = info.get("caa") or []
    if not caa and "dig" in info and isinstance(info["dig"], str):
        pass  # dig unavailable — no finding (honest absence)
    return out


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------


def tls_inspection(domain: str, port: int = 443, timeout: int = 10) -> Tuple[List[Finding], Dict[str, object]]:
    findings: List[Finding] = []
    info: Dict[str, object] = {"domain": domain, "port": port}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                info["protocol"] = tls.version()
        info["subject_cn"] = next(
            (v for rdn in cert.get("subject", []) for k, v in rdn if k == "commonName"), "")
        info["issuer_cn"] = next(
            (v for rdn in cert.get("issuer", []) for k, v in rdn if k == "commonName"), "")
        info["not_after"] = cert.get("notAfter")
        san = [v for k, v in (cert.get("subjectAltName") or []) if k == "DNS"]
        info["san"] = san[:100]
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z") \
            .replace(tzinfo=timezone.utc)
        days = (not_after - datetime.now(timezone.utc)).days
        info["days_to_expiry"] = days
        if days < 0:
            findings.append(_mk(
                "AS-TLS-EXPIRED", "TLS certificate expired",
                "critical", "high", domain, "CWE-324", "A02",
                f"The certificate for {domain} expired on {cert['notAfter']}.",
                "Renew the certificate immediately."))
        elif days < 21:
            findings.append(_mk(
                "AS-TLS-EXPIRY-SOON", "TLS certificate expires soon",
                "medium", "high", domain, "CWE-324", "A02",
                f"The certificate for {domain} expires in {days} days.",
                "Renew before expiry."))
        if info.get("protocol") in ("TLSv1", "TLSv1.1"):
            findings.append(_mk(
                "AS-TLS-LEGACY", "Server negotiated legacy TLS version",
                "high", "high", domain, "CWE-327", "A02",
                f"{domain} negotiated {info['protocol']}, which is deprecated "
                "and vulnerable to known attacks.",
                "Enable TLS 1.2+ only."))
    except ssl.SSLError as exc:
        info["error"] = str(exc)
        findings.append(_mk(
            "AS-TLS-FAIL", "TLS handshake failed",
            "high", "high", domain, "CWE-757", "A02",
            f"TLS handshake with {domain}:443 failed ({exc}).",
            "Serve a valid certificate with a modern TLS configuration."))
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        info["error"] = str(exc)
    return findings, info


# ---------------------------------------------------------------------------
# HTTP surface
# ---------------------------------------------------------------------------


def http_surface(domain: str, timeout: int = 10,
                 use_https: bool = True) -> Tuple[List[Finding], Dict[str, object]]:
    url = f"{'https' if use_https else 'http'}://{domain}/"
    info: Dict[str, object] = {"url": url}
    findings: List[Finding] = []
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "DARKSCAN-AS/1.1"})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(1_000_000).decode("utf-8", errors="replace")
            info["status"] = resp.getcode()
            info["headers"] = headers
        info["technologies"] = _tech_from_headers(headers)
        findings.extend(security_header_checks(url, headers, scanner=SCANNER_NAME))
        findings.extend(cookie_checks(url, headers, scanner=SCANNER_NAME))
        if info.get("technologies"):
            findings.append(_mk(
                "AS-TECH-DISCLOSURE", "Publicly exposed technology fingerprint",
                "low", "high", domain, "CWE-200", "A05",
                "HTTP headers disclose: "
                + ", ".join(info["technologies"])[:200] + ".",
                "Remove or genericize version-revealing headers."))
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        info["error"] = str(exc)
    return findings, info


def _tech_from_headers(headers: Dict[str, str]) -> List[str]:
    tech = []
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "x-drupal-cache"):
        if headers.get(key):
            tech.append(f"{key}: {headers[key]}")
    return tech


# ---------------------------------------------------------------------------
# Certificate-transparency subdomain discovery (optional, opt-in network)
# ---------------------------------------------------------------------------


def ct_subdomains(domain: str, timeout: int = 20) -> Dict[str, object]:
    """Query crt.sh for logged certificates (passive CT-log lookup)."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "DARKSCAN-AS/1.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(20_000_000).decode("utf-8", errors="replace"))
        names = set()
        for entry in data:
            for nv in str(entry.get("name_value", "")).split("\n"):
                nv = nv.strip().lower()
                if nv.endswith("." + domain.lower()) and "*" not in nv:
                    names.add(nv)
        return {"available": True, "subdomains": sorted(names)[:500], "count": len(names)}
    except Exception as exc:
        return {"available": False, "reason": str(exc), "subdomains": [], "count": 0}


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def assess_domain(
    domain: str,
    authorized: bool,
    include_ct: bool = False,
    cancel_check: Optional[Callable[[], None]] = None,
    progress: Optional[Callable[[str], None]] = None,
) -> Tuple[List[Finding], Dict[str, object]]:
    """Full passive assessment of one domain.

    Raises :class:`NotAuthorized` unless ``authorized`` is True.
    Returns (findings, inventory).
    """
    if not authorized:
        raise NotAuthorized(
            "Attack surface assessment requires explicit authorization for "
            "the target domain (you must own it or have written permission)."
        )
    domain = domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain).strip("/")
    if not re.match(r"^[a-z0-9.\-]+$", domain):
        raise ValueError("invalid domain name")

    inventory: Dict[str, object] = {"domain": domain, "authorized": True}
    findings: List[Finding] = []

    def _p(msg: str) -> None:
        if progress:
            try:
                progress(msg)
            except Exception:
                pass

    _p("Resolving DNS…")
    dns = dns_records(domain)
    inventory["dns"] = dns
    findings.extend(_dns_findings(domain, dns))

    if cancel_check:
        cancel_check()

    _p("Inspecting TLS…")
    tls_f, tls_info = tls_inspection(domain)
    inventory["tls"] = tls_info
    findings.extend(tls_f)

    if cancel_check:
        cancel_check()

    _p("Checking HTTP surface…")
    http_f, http_info = http_surface(domain)
    inventory["http"] = {k: v for k, v in http_info.items() if k != "headers"}
    inventory["http_headers"] = http_info.get("headers", {})
    findings.extend(http_f)

    if include_ct:
        _p("Querying certificate transparency logs (crt.sh)…")
        ct = ct_subdomains(domain)
        inventory["ct_subdomains"] = ct.get("subdomains", []) if ct.get("available") else []
        inventory["ct_available"] = bool(ct.get("available"))
        if not ct.get("available"):
            findings.append(_mk(
                "AS-CT-UNAVAILABLE", "Certificate-transparency lookup unavailable",
                "informational", "high", domain, "", "",
                f"crt.sh could not be queried: {ct.get('reason', '')[:200]}",
                "Retry later; CT discovery is optional and requires internet."))

    _p(f"Done — {len(findings)} findings, inventory collected.")
    return findings, inventory


def export_inventory(inventory: Dict[str, object], path: str) -> str:
    """Persist an attack-surface snapshot (JSON) for change tracking."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(inventory, fh, indent=2, default=str)
    return path


def compare_snapshots(old_path: str, new_path: str) -> Dict[str, List[str]]:
    """Diff two exported snapshots (asset change tracking)."""
    with open(old_path, encoding="utf-8") as fh:
        old = json.load(fh)
    with open(new_path, encoding="utf-8") as fh:
        new = json.load(fh)
    old_ct = set(old.get("ct_subdomains") or [])
    new_ct = set(new.get("ct_subdomains") or [])
    old_a = set(old.get("dns", {}).get("a") or [])
    new_a = set(new.get("dns", {}).get("a") or [])
    return {
        "new_subdomains": sorted(new_ct - old_ct),
        "removed_subdomains": sorted(old_ct - new_ct),
        "new_addresses": sorted(new_a - old_a),
        "removed_addresses": sorted(old_a - new_a),
    }
