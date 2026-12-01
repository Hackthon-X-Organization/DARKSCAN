"""Misc helpers shared across the codebase."""

from __future__ import annotations

import re
import shutil
import subprocess
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional


# ---------------------------------------------------------------------------
# Time / formatting
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def format_duration(seconds: float) -> str:
    if seconds < 0:
        seconds = 0
    h = int(seconds // 3600)
    m = int((seconds % 3600) // 60)
    s = int(seconds % 60)
    if h:
        return f"{h}h {m}m {s}s"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


def format_timestamp(iso: str) -> str:
    """Render an ISO timestamp in a human-friendly way for the UI."""
    if not iso:
        return ""
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return iso


# ---------------------------------------------------------------------------
# Filesystem
# ---------------------------------------------------------------------------

def safe_resolve(path: str, base: Optional[str] = None) -> Path:
    """Resolve ``path`` while preventing path traversal outside ``base``.

    Symlinks are NOT followed by default (config.follow_symlinks=False). The
    caller is responsible for honoring that setting before walking.
    """
    p = Path(path).expanduser()
    if base:
        base_p = Path(base).expanduser().resolve(strict=False)
        resolved = (base_p / p).resolve(strict=False) if not p.is_absolute() else p.resolve(strict=False)
        try:
            resolved.relative_to(base_p)
        except ValueError:
            # Outside base — refuse.
            raise PermissionError(f"Path '{path}' escapes base '{base}'")
        return resolved
    return p.resolve(strict=False)


def is_within(path: Path, root: Path) -> bool:
    try:
        Path(path).resolve(strict=False).relative_to(Path(root).resolve(strict=False))
        return True
    except ValueError:
        return False


def read_text_safely(path: Path, max_bytes: int = 5 * 1024 * 1024) -> Optional[str]:
    """Read up to ``max_bytes`` bytes of a text file.

    Returns None if the file is missing, too large, or not valid UTF-8.
    """
    try:
        size = path.stat().st_size
        if size > max_bytes:
            return None
        with path.open("rb") as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None  # truncated
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            try:
                return data.decode("latin-1")
            except Exception:
                return None
    except (OSError, PermissionError):
        return None


def get_file_language(path: Path) -> str:
    """Map a filename to a language label using the config table."""
    from darkscan.config import SUPPORTED_EXTENSIONS, DEPENDENCY_MANIFESTS

    name = path.name
    if name in DEPENDENCY_MANIFESTS:
        return DEPENDENCY_MANIFESTS[name]
    if name.startswith("Dockerfile"):
        return "dockerfile"
    suffix = path.suffix.lower()
    for lang, exts in SUPPORTED_EXTENSIONS.items():
        if suffix in exts:
            return lang
    return ""


# ---------------------------------------------------------------------------
# Subprocess (safe)
# ---------------------------------------------------------------------------

def run_subprocess(
    args: List[str],
    *,
    cwd: Optional[str] = None,
    timeout: int = 120,
    env: Optional[dict] = None,
) -> tuple[int, str, str]:
    """Run a subprocess safely using an argument array (NO shell=True).

    Returns (returncode, stdout, stderr). Captures both streams. Never raises
    on non-zero exit; the caller decides how to interpret the code.
    """
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            timeout=timeout,
            capture_output=True,
            text=True,
            env=env,
            check=False,
            shell=False,  # explicit; never change this
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT"
    except FileNotFoundError:
        return 127, "", "NOT_FOUND"
    except Exception as exc:
        return 1, "", f"EXC: {exc}"


def which(cmd: str) -> Optional[str]:
    """Return the absolute path to ``cmd`` if present on PATH."""
    return shutil.which(cmd)


# ---------------------------------------------------------------------------
# String helpers
# ---------------------------------------------------------------------------

def truncate(text: str, limit: int = 200) -> str:
    if not text:
        return ""
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def slugify(text: str) -> str:
    text = unicodedata.normalize("NFKD", text)
    text = re.sub(r"[^\w\s-]", "", text).strip().lower()
    return re.sub(r"[-\s]+", "-", text) or "darkscan"


def snippet_from_lines(lines: List[str], line_no: int, context: int = 2) -> str:
    """Return a code snippet around ``line_no`` (1-indexed)."""
    if not lines:
        return ""
    start = max(1, line_no - context)
    end = min(len(lines), line_no + context)
    out = []
    for i in range(start, end + 1):
        marker = ">>" if i == line_no else "  "
        out.append(f"{marker} {i:>4}: {lines[i - 1]}")
    return "\n".join(out)


def sanitize_for_html(text: str) -> str:
    """Escape a string for safe inclusion in HTML output."""
    if not text:
        return ""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def sanitize_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "report"
