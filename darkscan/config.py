"""Application configuration and runtime paths.

Centralizes default settings, paths, scan profiles, and rule definitions so
that every module reads from a single source of truth. Settings are persisted
in SQLite (see :mod:`darkscan.database`) but the defaults and the in-memory
representation live here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List

APP_NAME = "DARKSCAN"
APP_TITLE = "DARKSCAN — APPLICATION SECURITY INTELLIGENCE"
APP_TAGLINE = "Advanced Code Analysis. Vulnerability Detection. Security Intelligence."
APP_VERSION = "1.0.1"
APP_AUTHOR = "DARKSCAN Project"
APP_LICENSE = "MIT"

# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------

# When frozen/packaged, sys.frozen is set; otherwise we are running from source.
def _project_root() -> Path:
    here = Path(__file__).resolve().parent
    return here.parent  # DARKSCAN/darkscan/ -> DARKSCAN/


PROJECT_ROOT = _project_root()
ASSETS_DIR = PROJECT_ROOT / "assets"

# User data lives under XDG_DATA_HOME (~/.local/share/darkscan) when available.
def _user_data_dir() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "darkscan"


USER_DATA_DIR = _user_data_dir()
DEFAULT_DB_PATH = USER_DATA_DIR / "darkscan.db"
DEFAULT_REPORT_DIR = USER_DATA_DIR / "reports"
DEFAULT_LOG_DIR = USER_DATA_DIR / "logs"

# ---------------------------------------------------------------------------
# Scan profiles
# ---------------------------------------------------------------------------

PROFILE_QUICK = "quick"
PROFILE_STANDARD = "standard"
PROFILE_DEEP = "deep"

PROFILE_DESCRIPTIONS: Dict[str, str] = {
    PROFILE_QUICK: (
        "Fast preliminary auditing. File discovery, basic static analysis, "
        "common bug detection, basic secret scanning, basic security checks."
    ),
    PROFILE_STANDARD: (
        "Regular security audits. All quick-scan checks plus full static "
        "analysis, dependency analysis, credential detection, configuration "
        "checks, custom rules and OWASP vulnerability patterns."
    ),
    PROFILE_DEEP: (
        "Comprehensive auditing. All standard-scan checks plus expanded rule "
        "sets, advanced pattern analysis, extended dependency checks, "
        "additional secret detection, Docker/container and IaC configuration "
        "checks, duplicate code detection and more comprehensive reporting. "
        "Deep scanning does NOT provide a complete security guarantee."
    ),
}

# The set of engines enabled per profile. Booleans are evaluated in the worker.
# "taint_analysis" is the AST-based data-flow layer for Python (additive; the
# regex engines keep running). "secret_git_history" scans git history for
# deleted secrets (requires git; skipped gracefully when unavailable).
PROFILE_ENGINES: Dict[str, Dict[str, bool]] = {
    PROFILE_QUICK: {
        "file_discovery": True,
        "static_analysis": True,
        "bug_detection": True,
        "secret_scanner": True,
        "taint_analysis": False,
        "vulnerability_detection": False,
        "dependency_scanner": False,
        "owasp_mapper": False,
        "integrations_bandit": False,
        "integrations_semgrep": False,
        "integrations_ruff": True,
        "integrations_eslint": False,
        "integrations_gitleaks": True,
        "integrations_osv": False,
        "duplicate_detection": False,
        "docker_checks": False,
        "secret_git_history": False,
        "container_checks": False,
        "iac_checks": False,
        "custom_rules": False,
    },
    PROFILE_STANDARD: {
        "file_discovery": True,
        "static_analysis": True,
        "bug_detection": True,
        "secret_scanner": True,
        "taint_analysis": True,
        "vulnerability_detection": True,
        "dependency_scanner": True,
        "owasp_mapper": True,
        "integrations_bandit": True,
        "integrations_semgrep": True,
        "integrations_ruff": True,
        "integrations_eslint": True,
        "integrations_gitleaks": True,
        "integrations_osv": True,
        "duplicate_detection": False,
        "docker_checks": False,
        "secret_git_history": False,
        "container_checks": False,
        "iac_checks": False,
        "custom_rules": True,
    },
    PROFILE_DEEP: {
        "file_discovery": True,
        "static_analysis": True,
        "bug_detection": True,
        "secret_scanner": True,
        "taint_analysis": True,
        "vulnerability_detection": True,
        "dependency_scanner": True,
        "owasp_mapper": True,
        "integrations_bandit": True,
        "integrations_semgrep": True,
        "integrations_ruff": True,
        "integrations_eslint": True,
        "integrations_gitleaks": True,
        "integrations_osv": True,
        "duplicate_detection": True,
        "docker_checks": True,
        "secret_git_history": True,
        "container_checks": True,
        "iac_checks": True,
        "custom_rules": True,
    },
}

# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------

# Languages we will read & statically analyze (regex over file extensions).
SUPPORTED_EXTENSIONS: Dict[str, List[str]] = {
    "python": [".py", ".pyi", ".pyw"],
    "javascript": [".js", ".mjs", ".cjs", ".jsx"],
    "typescript": [".ts", ".tsx"],
    "java": [".java"],
    "c": [".c", ".h"],
    "cpp": [".cpp", ".cxx", ".cc", ".hpp", ".hh"],
    "php": [".php"],
    "go": [".go"],
    "ruby": [".rb"],
    "rust": [".rs"],
    "html": [".html", ".htm"],
    "css": [".css", ".scss", ".sass"],
    "sql": [".sql"],
    "shell": [".sh", ".bash", ".zsh"],
    "yaml": [".yaml", ".yml"],
    "json": [".json"],
    "xml": [".xml"],
    "dockerfile": ["Dockerfile", "Dockerfile.*"],
    "config": [".ini", ".cfg", ".conf", ".env", ".properties", ".toml"],
}

# Directories we always exclude by default.
DEFAULT_EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "target",
    "out",
    "bin",
    ".next",
    ".nuxt",
    ".idea",
    ".vscode",
    "coverage",
    ".cache",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    ".eggs",
    "vendor",
    "tmp",
    "temp",
    "fixtures",
}

# Dependency manifests and the languages they belong to.
DEPENDENCY_MANIFESTS = {
    "requirements.txt": "python",
    "requirements-dev.txt": "python",
    "pyproject.toml": "python",
    "Pipfile": "python",
    "Pipfile.lock": "python",
    "poetry.lock": "python",
    "package.json": "javascript",
    "package-lock.json": "javascript",
    "yarn.lock": "javascript",
    "composer.json": "php",
    "composer.lock": "php",
    "Gemfile": "ruby",
    "Gemfile.lock": "ruby",
    "Cargo.toml": "rust",
    "Cargo.lock": "rust",
    "go.mod": "go",
    "go.sum": "go",
}

# ---------------------------------------------------------------------------
# Settings dataclass
# ---------------------------------------------------------------------------

@dataclass
class Settings:
    """Persisted application settings."""

    # Theme
    theme: str = "darkscan-dark"

    # File discovery
    excluded_dirs: List[str] = field(default_factory=lambda: sorted(DEFAULT_EXCLUDED_DIRS))
    excluded_extensions: List[str] = field(default_factory=list)
    max_file_size_mb: int = 5
    follow_symlinks: bool = False

    # Scanning
    max_workers: int = 4
    scan_timeout_seconds: int = 1800  # 30 minutes hard limit per scan
    default_profile: str = PROFILE_STANDARD

    # Optional AI assistance. DARKSCAN works fully without any of this: the
    # deterministic local scanning pipeline NEVER calls an AI provider. When
    # "ai_provider" is set to an OpenAI-compatible base URL AND the user
    # explicitly approves each request, snippets (with secrets masked) may be
    # sent out for explanation. Empty string = feature disabled.
    ai_provider: str = ""          # e.g. "https://api.openai.com/v1" (off by default)
    ai_api_key_env: str = ""       # name of the env var holding the API key

    # CI/CD security gate used by the CLI (see run.py --fail-on). "none"
    # preserves the historical exit-code behavior (always 0 on success).
    security_gate: str = "none"  # none|critical|high|medium|low

    # Incremental scanning (additive in v1.1): per-file engines re-analyze
    # only files whose mtime/size changed since the previous successful scan
    # of the same project; findings from unchanged files are carried over.
    # Deep scans always re-analyze everything. Default OFF (full scan).
    incremental_scans: bool = False

    # Rules engine (additive in v1.1): built-in rules listed here are skipped
    # by the detection engines. Managed on the Settings page.
    disabled_rule_ids: List[str] = field(default_factory=list)

    # Web assessment (DAST) defaults. Active probing is opt-in per scan;
    # these only cap how far an authorized scan may go.
    dast_rate_limit_ms: int = 250
    dast_timeout_seconds: int = 10
    dast_max_requests: int = 60

    # Network
    enable_internet_checks: bool = False  # default offline-first

    # Output
    report_dir: str = str(DEFAULT_REPORT_DIR)
    log_dir: str = str(DEFAULT_LOG_DIR)
    db_path: str = str(DEFAULT_DB_PATH)
    log_verbosity: str = "INFO"  # DEBUG/INFO/WARNING/ERROR

    # Notifications
    notify_on_scan_complete: bool = True
    notify_on_critical: bool = True

    # Editor
    preferred_editor: str = ""  # empty -> auto-detect (code, geany, vim)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Settings":
        defaults = cls()
        if not data:
            return defaults
        kwargs = {k: v for k, v in data.items() if hasattr(defaults, k)}
        return cls(**kwargs)


# ---------------------------------------------------------------------------
# Severity weighting for scoring (see SCORING_METHODOLOGY.md)
# ---------------------------------------------------------------------------

# Points subtracted per finding of a given severity. Total subtraction is
# capped so a project cannot go below 0. The exact formula lives in
# darkscan/scanner/scoring.py.
SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 12,
    "medium": 5,
    "low": 2,
    "informational": 1,
}

# Risk bands derived from the score.
RISK_BANDS = [
    (80, "Low", "#00ff88"),
    (60, "Moderate", "#ffcc00"),
    (40, "Elevated", "#ff8800"),
    (20, "High", "#ff4400"),
    (0, "Critical", "#ff0044"),
]


def ensure_user_dirs() -> None:
    """Create the user data directories on first run."""
    for p in (USER_DATA_DIR, DEFAULT_DB_PATH.parent, DEFAULT_REPORT_DIR, DEFAULT_LOG_DIR):
        try:
            Path(p).mkdir(parents=True, exist_ok=True)
        except Exception:
            # Best effort — settings page will report issues if it cannot write.
            pass
