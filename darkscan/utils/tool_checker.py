"""Detect installed security tools and their versions.

This module NEVER installs anything. It only probes the system and reports
status. The GUI's "Scanner Tools" page calls into this module and shows the
user installation instructions for missing tools.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from darkscan.utils.helpers import run_subprocess, which


@dataclass
class ToolInfo:
    name: str
    binary: str
    installed: bool
    version: str = ""
    path: str = ""
    install_hint: str = ""
    last_ok: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "binary": self.binary,
            "installed": self.installed,
            "version": self.version,
            "path": self.path,
            "install_hint": self.install_hint,
            "last_ok": self.last_ok,
        }


# Order matters for the Tools page UI.
SUPPORTED_TOOLS: List[dict] = [
    {
        "name": "Bandit",
        "binary": "bandit",
        "version_args": ["--version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "pip install bandit   (or: sudo apt install bandit)",
    },
    {
        "name": "Semgrep",
        "binary": "semgrep",
        "version_args": ["--version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "pip install semgrep   (or: brew install semgrep)",
    },
    {
        "name": "Ruff",
        "binary": "ruff",
        "version_args": ["--version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "pip install ruff",
    },
    {
        "name": "ESLint",
        "binary": "eslint",
        "version_args": ["--version"],
        "version_regex": r"v(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "npm install -g eslint",
    },
    {
        "name": "Gitleaks",
        "binary": "gitleaks",
        "version_args": ["version"],
        "version_regex": r"v(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "Install from https://github.com/gitleaks/gitleaks/releases",
    },
    {
        "name": "OSV Scanner",
        "binary": "osv-scanner",
        "version_args": ["--version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "Install from https://github.com/google/osv-scanner/releases",
    },
    # Optional assessment tools used by the dedicated security pages
    # (additive in v1.1 — every integration degrades gracefully when missing).
    {
        "name": "Trivy",
        "binary": "trivy",
        "version_args": ["--version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "sudo apt-get install trivy   (container image scanning)",
    },
    {
        "name": "Syft",
        "binary": "syft",
        "version_args": ["--version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin   (SBOM)",
    },
    {
        "name": "Checkov",
        "binary": "checkov",
        "version_args": ["--version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "pip install checkov   (IaC scanning)",
    },
    {
        "name": "Kubescape",
        "binary": "kubescape",
        "version_args": ["version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash   (K8s scanning)",
    },
    {
        "name": "Prowler",
        "binary": "prowler",
        "version_args": ["--version"],
        "version_regex": r"(\d+\.\d+(?:\.\d+)?)",
        "install_hint": "pip install prowler   (cloud posture assessment)",
    },
]


def _detect_one(spec: dict) -> ToolInfo:
    binary = spec["binary"]
    path = which(binary)
    info = ToolInfo(
        name=spec["name"],
        binary=binary,
        installed=bool(path),
        path=path or "",
        install_hint=spec.get("install_hint", ""),
    )
    if not path:
        return info
    # Probe version.
    code, out, err = run_subprocess([binary, *spec.get("version_args", ["--version"])], timeout=15)
    if code in (0, 1):  # some tools print version to stderr or exit 1 for --version
        text = (out + "\n" + err).strip()
        regex = spec.get("version_regex")
        if regex:
            m = re.search(regex, text)
            if m:
                info.version = m.group(1)
                info.last_ok = True
        if not info.version:
            info.version = text.splitlines()[0][:80] if text else ""
            info.last_ok = True
    return info


def detect_all() -> Dict[str, ToolInfo]:
    return {spec["name"]: _detect_one(spec) for spec in SUPPORTED_TOOLS}


def detect_one(name: str) -> Optional[ToolInfo]:
    for spec in SUPPORTED_TOOLS:
        if spec["name"].lower() == name.lower() or spec["binary"] == name:
            return _detect_one(spec)
    return None


def is_available(binary: str) -> bool:
    return bool(which(binary))
