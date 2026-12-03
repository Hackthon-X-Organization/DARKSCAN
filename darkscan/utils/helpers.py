"""Misc helpers shared across the codebase."""

from __future__ import annotations

import re
import shutil
import subprocess
import threading
import time
import io
import tokenize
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


# ---------------------------------------------------------------------------
# Secret-interesting files (shared by file discovery and the secret scanner)
# ---------------------------------------------------------------------------

# Files that should be scanned for secrets even though they carry no
# recognized language extension (get_file_language returns "" for them).
PRIVATE_KEY_FILENAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
SECRET_FILE_SUFFIXES = (".pem", ".p12", ".pfx", ".key")


def is_secret_interesting_file(path: Path) -> bool:
    """True when the FILE NAME itself suggests credential material
    (private key files, environment files). File discovery uses this so such
    files are not silently skipped before the secret scanner can check them."""
    name = path.name.lower()
    if name in PRIVATE_KEY_FILENAMES or name.startswith(".env"):
        return True
    return any(name.endswith(s) for s in SECRET_FILE_SUFFIXES)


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


# ---------------------------------------------------------------------------
# Python string/comment span detection (false-positive reduction)
# ---------------------------------------------------------------------------

def python_string_comment_spans(text: str) -> List[Tuple[int, int]]:
    """Return the absolute character ranges of every string literal and
    comment token in a Python source text.

    Regex engines cannot tell code from string contents, so a rule such as
    ``exec(`` also matches the word ``exec()`` inside a documentation string,
    a remediation hint or test data written as a string. Tokenizing the file
    gives the exact ranges that are NOT executable code.

    If the file cannot be tokenized (severe syntax errors), the spans
    collected up to that point are dropped and an empty list is returned so
    the conservative (reporting) behavior is preserved.
    """
    try:
        starts: List[int] = [0]
        for line in text.splitlines(keepends=True):
            starts.append(starts[-1] + len(line))
        # Python 3.12 tokenizes f-strings into FSTRING_* tokens; on older
        # interpreters those constants do not exist, so build the set defensively.
        string_types = {tokenize.STRING, tokenize.COMMENT}
        for name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END"):
            if hasattr(tokenize, name):
                string_types.add(getattr(tokenize, name))
        spans: List[Tuple[int, int]] = []
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type in string_types:
                abs_start = starts[tok.start[0] - 1] + tok.start[1]
                abs_end = starts[tok.end[0] - 1] + tok.end[1]
                if abs_end > abs_start:
                    spans.append((abs_start, abs_end))
        return spans
    except Exception:
        return []


def offset_in_spans(offset: int, spans: List[Tuple[int, int]]) -> bool:
    """True when ``offset`` falls inside any (start, end) span."""
    return any(start <= offset < end for start, end in spans)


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
    # Dotfiles such as ".env" or ".env.local" have NO pathlib suffix (Python
    # treats the leading dot as part of the name), so the extension table
    # never matched them and committed environment files were silently skipped
    # by file discovery. Recognize them explicitly.
    low = name.lower()
    if low == ".env" or low.startswith(".env."):
        return "config"
    return ""


# ---------------------------------------------------------------------------
# Subprocess (safe)
# ---------------------------------------------------------------------------

# Upper bound on captured subprocess output, to keep memory bounded on very
# noisy tools. Output is truncated to the LAST `max_output_bytes` characters
# because scanners usually print their JSON report at the end.
DEFAULT_SUBPROCESS_OUTPUT_LIMIT = 2_000_000  # 2 MB of text per stream


class _SubprocessRegistry:
    """Tracks running subprocesses so a scan cancellation or engine timeout
    can terminate them instead of leaving orphaned tools behind."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: set["subprocess.Popen"] = set()

    def register(self, proc: "subprocess.Popen") -> None:
        with self._lock:
            self._procs.add(proc)

    def unregister(self, proc: "subprocess.Popen") -> None:
        with self._lock:
            self._procs.discard(proc)

    def terminate_all(self) -> int:
        """Terminate every tracked subprocess. Returns how many were killed."""
        killed = 0
        with self._lock:
            procs = list(self._procs)
        for proc in procs:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    killed += 1
            except Exception:
                pass
        return killed


SUBPROCESS_REGISTRY = _SubprocessRegistry()


def terminate_active_subprocesses() -> int:
    """Terminate all subprocesses started via :func:`run_subprocess`.

    Called by the scan pipeline when a scan is cancelled or times out so that
    external tools (bandit, semgrep, gitleaks, osv-scanner, git, …) do not
    keep running in the background.
    """
    return SUBPROCESS_REGISTRY.terminate_all()


def run_subprocess(
    args: List[str],
    *,
    cwd: Optional[str] = None,
    timeout: int = 120,
    env: Optional[dict] = None,
    cancel_event: Optional["threading.Event"] = None,
    output_limit: int = DEFAULT_SUBPROCESS_OUTPUT_LIMIT,
) -> tuple[int, str, str]:
    """Run a subprocess safely using an argument array (NO shell=True).

    Returns (returncode, stdout, stderr). Captures both streams (each capped
    at ``output_limit`` characters). Never raises on non-zero exit; the caller
    decides how to interpret the code.

    Improvements over the original implementation (behavior-compatible):
      - ``cancel_event``: when set, the child process is terminated early and
        the call returns returncode 130 with reason CANCELLED.
      - ``timeout`` is enforced per call (the caller passes the remaining
        scan-time budget), and the child is killed on timeout.
      - Output streams are truncated to ``output_limit`` characters.
    """
    try:
        proc = subprocess.Popen(
            args,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            shell=False,  # explicit; never change this
            start_new_session=True,  # own process group -> clean terminate
        )
    except FileNotFoundError:
        return 127, "", "NOT_FOUND"
    except Exception as exc:
        return 1, "", f"EXC: {exc}"

    SUBPROCESS_REGISTRY.register(proc)

    # Drain the pipes in daemon threads so the child never blocks on a full
    # pipe buffer (large JSON reports can exceed the 64KB OS pipe buffer).
    out_chunks: List[str] = []
    err_chunks: List[str] = []

    def _drain(pipe, sink) -> None:
        try:
            for line in iter(pipe.readline, ""):
                sink.append(line)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    cancelled = False
    poll_interval = 0.1
    waited = 0.0
    hard_deadline = max(1, timeout)
    try:
        while True:
            code = proc.poll()
            if code is not None:
                break
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                _terminate_process_tree(proc)
                break
            if waited >= hard_deadline:
                timed_out = True
                _terminate_process_tree(proc)
                break
            time.sleep(poll_interval)
            waited += poll_interval

        try:
            t_out.join(timeout=5)
            t_err.join(timeout=5)
        except Exception:
            pass
        out = "".join(out_chunks)
        err = "".join(err_chunks)
        if len(out) > output_limit:
            out = out[-output_limit:]
        if len(err) > output_limit:
            err = err[-output_limit:]
        if cancelled:
            return 130, out, "CANCELLED"
        if timed_out:
            return 124, out, "TIMEOUT"
        return proc.returncode if proc.returncode is not None else 1, out, err
    except Exception as exc:
        return 1, "", f"EXC: {exc}"
    finally:
        SUBPROCESS_REGISTRY.unregister(proc)


def _terminate_process_tree(proc: "subprocess.Popen") -> None:
    """Best-effort termination of a child process (and its group on POSIX)."""
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        # POSIX: kill the whole process group (start_new_session=True above).
        import signal
        import os as _os
        _os.killpg(proc.pid, signal.SIGTERM)
    except Exception:
        pass
    try:
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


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
