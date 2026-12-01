"""Logging configuration for DARKSCAN.

Logs go to a rotating file under the user data dir AND to stderr when running
from a terminal. Secrets should never appear in log messages — the scanning
code is responsible for masking before logging.
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Optional

from darkscan.config import DEFAULT_LOG_DIR, ensure_user_dirs

_LOGGER_NAME = "darkscan"
_initialized: Optional[logging.Logger] = None


def get_logger(level: str = "INFO") -> logging.Logger:
    global _initialized
    if _initialized is not None:
        try:
            _initialized.setLevel(getattr(logging, level.upper(), logging.INFO))
        except Exception:
            pass
        return _initialized

    ensure_user_dirs()
    log_path = Path(DEFAULT_LOG_DIR) / "darkscan.log"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            log_path, maxBytes=2_000_000, backupCount=5, encoding="utf-8"
        )
    except Exception:
        handler = logging.StreamHandler(sys.stderr)
    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(fmt)

    logger = logging.getLogger(_LOGGER_NAME)
    logger.handlers.clear()
    logger.addHandler(handler)
    if sys.stderr and sys.stderr.isatty():
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(fmt)
        logger.addHandler(stream)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    _initialized = logger
    return logger
