"""Recursive file discovery.

Honors excluded directories, excluded extensions, max file size, and the
symlink policy. The function is a plain generator so the worker can stream
progress without buffering every path in memory.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Set

from darkscan.config import DEFAULT_EXCLUDED_DIRS
from darkscan.utils.helpers import get_file_language, is_secret_interesting_file
from darkscan.utils.logger import get_logger

log = get_logger()


def _matches_any(name: str, patterns: Set[str]) -> bool:
    """Case-insensitive match against literal names or glob-like patterns."""
    n = name.lower()
    for p in patterns:
        p = p.lower().lstrip("/")
        if "*" in p:
            prefix = p.split("*", 1)[0]
            if prefix and n.startswith(prefix):
                return True
            if not prefix:
                return True
        elif n == p:
            return True
    return False


def discover_files(
    root: Path,
    excluded_dirs: Set[str] = None,
    excluded_extensions: Set[str] = None,
    max_file_size_mb: int = 5,
    follow_symlinks: bool = False,
) -> List[Path]:
    """Return a sorted list of supported files under ``root``.

    We materialize the list because downstream engines need the count for
    progress reporting. For very large projects this is bounded by the
    excluded dirs and the supported-extensions filter.
    """
    excluded_dirs = set(excluded_dirs or DEFAULT_EXCLUDED_DIRS)
    excluded_extensions = set(e.lower() for e in (excluded_extensions or []))
    max_bytes = max_file_size_mb * 1024 * 1024
    results: List[Path] = []

    if not root.exists():
        log.warning("discover_files: root does not exist: %s", root)
        return results

    # We use os.walk so we can prune excluded dirs in-place.
    for dirpath, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=follow_symlinks, onerror=log.warning
    ):
        # Prune excluded dirs in-place so we don't descend into them.
        kept = []
        for d in dirnames:
            if d in excluded_dirs or _matches_any(d, excluded_dirs):
                continue
            full = Path(dirpath) / d
            try:
                if full.is_symlink() and not follow_symlinks:
                    continue
            except OSError:
                continue
            kept.append(d)
        dirnames[:] = kept

        for fname in filenames:
            if fname in (".DS_Store", "Thumbs.db"):
                continue
            ext = Path(fname).suffix.lower()
            if ext and ext in excluded_extensions:
                continue
            full = Path(dirpath) / fname
            try:
                if full.is_symlink() and not follow_symlinks:
                    continue
                if not full.is_file():
                    continue
                st = full.stat()
                if st.st_size > max_bytes:
                    continue
            except (OSError, PermissionError):
                continue
            # Filter by supported language OR manifest filename. Also keep
            # credential-material files (id_rsa, *.pem, .env, ...) that have
            # no language, so the secret scanner can inspect them.
            lang = get_file_language(full)
            if lang or is_secret_interesting_file(full):
                results.append(full)

    results.sort()
    log.info("discover_files: %d files under %s", len(results), root)
    return results


def count_by_language(files: List[Path]) -> dict:
    counts: dict = {}
    for f in files:
        lang = get_file_language(f)
        if not lang:
            continue
        counts[lang] = counts.get(lang, 0) + 1
    return counts
