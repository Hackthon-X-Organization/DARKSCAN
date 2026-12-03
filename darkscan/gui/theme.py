"""Centralized theme management for DARKSCAN.

Both application themes are defined here as token palettes.  The single QSS
definition lives in ``styles.qss`` as a token template; :func:`build_qss`
substitutes the palette of the requested theme into that template.  This
avoids duplicate styling definitions: dark mode uses exactly the colors of
the original 1.0.x stylesheet.

The selected theme is persisted in the SQLite settings table under the key
``ui.theme`` (falling back to the legacy ``Settings.theme`` field).  Switching
themes never touches scan state or user data — it only re-applies the
application stylesheet.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Tuple

QSS_PATH = Path(__file__).parent / "styles.qss"

THEME_DARK = "darkscan-dark"
THEME_LIGHT = "darkscan-light"

# Token palettes.  Every token below MUST appear in styles.qss.
PALETTES: Dict[str, Dict[str, str]] = {
    THEME_DARK: {
        # Window / surfaces
        "bg": "#0a0e14",
        "surface": "#131922",
        "surface_hover": "#1b2330",
        "btn_hover_bg": "#232d40",
        "pressed": "#131922",
        "input_bg": "#0e1420",
        # Borders
        "border": "#1d2433",
        "border_strong": "#2a3447",
        # Text
        "text": "#c8d3e0",
        "muted": "#6b7686",
        "disabled": "#3a4456",
        # Accents
        "accent": "#00ff88",
        "accent_hover": "#00cc70",
        "accent2": "#00ccff",
        "on_accent": "#0a0e14",
        # Severity
        "critical": "#ff0044",
        "critical_hover": "#cc0036",
        "high": "#ff4400",
        "medium": "#ffcc00",
        "low": "#00ccff",
        "info": "#888888",
    },
    THEME_LIGHT: {
        "bg": "#f2f4f8",
        "surface": "#ffffff",
        "surface_hover": "#e8edf4",
        "btn_hover_bg": "#e8edf4",
        "pressed": "#dfe6ee",
        "input_bg": "#ffffff",
        "border": "#d8dee8",
        "border_strong": "#b6c1d1",
        "text": "#1b2530",
        "muted": "#5c6878",
        "disabled": "#9aa5b5",
        "accent": "#00995c",
        "accent_hover": "#00804c",
        "accent2": "#0969da",
        "on_accent": "#ffffff",
        "critical": "#d5153f",
        "critical_hover": "#a51033",
        "high": "#e0511a",
        "medium": "#a37f00",
        "low": "#0969da",
        "info": "#718090",
    },
}

_THEME_LABELS: Dict[str, str] = {
    THEME_DARK: "Dark (cyber)",
    THEME_LIGHT: "Light",
}

_TOKEN_RE = re.compile(r"\$\{([a-z_0-9]+)\}")

_SEVERITY_TO_TOKEN = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
}


def available_themes() -> List[Tuple[str, str]]:
    """[(theme_key, human label)] in preference order."""
    return [(k, _THEME_LABELS[k]) for k in (THEME_DARK, THEME_LIGHT)]


def theme_label(key: str) -> str:
    return _THEME_LABELS.get(key, key)


def build_qss(theme_key: str) -> str:
    """Return the full stylesheet for ``theme_key``.

    Unknown tokens are left untouched so a mismatch is visible in QA instead
    of silently producing broken styling.
    """
    tokens = PALETTES.get(theme_key, PALETTES[THEME_DARK])

    def _repl(match: "re.Match[str]") -> str:
        return tokens.get(match.group(1), match.group(0))

    return _TOKEN_RE.sub(_repl, QSS_PATH.read_text(encoding="utf-8"))


def token(theme_key: str, name: str) -> str:
    """Single color token of a theme (used by code-drawn UI and charts)."""
    return PALETTES.get(theme_key, PALETTES[THEME_DARK]).get(name, "#888888")


def severity_color(theme_key: str, severity: str) -> str:
    """Theme-aware color for a severity value ("critical"…"informational")."""
    return token(theme_key, _SEVERITY_TO_TOKEN.get((severity or "").lower(), "info"))


def chart_palette(theme_key: str) -> Dict[str, str]:
    """Theme-aware colors for charts (series, axes, grid)."""
    return {
        "accent": token(theme_key, "accent"),
        "accent2": token(theme_key, "accent2"),
        "critical": token(theme_key, "critical"),
        "high": token(theme_key, "high"),
        "medium": token(theme_key, "medium"),
        "low": token(theme_key, "low"),
        "info": token(theme_key, "info"),
        "text": token(theme_key, "text"),
        "muted": token(theme_key, "muted"),
        "border": token(theme_key, "border"),
        "surface": token(theme_key, "surface"),
    }


class ThemeManager:
    """Loads, applies and persists the application theme.

    The manager owns the single source of truth for the active theme key and
    is shared with every page through the page context.
    """

    def __init__(self, db=None, settings=None):
        self._db = db
        self._settings = settings
        self.current = self._load()

    # ------------------------------------------------------------------

    def _load(self) -> str:
        if self._db is not None:
            try:
                v = self._db.get_setting("ui.theme", None)
                if isinstance(v, str) and v in PALETTES:
                    return v
            except Exception:
                pass
        legacy = getattr(self._settings, "theme", None)
        if legacy in PALETTES:
            return legacy
        return THEME_DARK

    def apply(self, app) -> bool:
        """Apply the current theme stylesheet to the whole application."""
        try:
            app.setStyleSheet(build_qss(self.current))
            return True
        except Exception:
            return False

    def set_theme(self, app, key: str) -> None:
        """Switch theme, persist the choice, re-apply the stylesheet."""
        if key not in PALETTES:
            raise ValueError(f"unknown theme: {key!r}")
        self.current = key
        self.apply(app)
        if self._db is not None:
            try:
                self._db.set_setting("ui.theme", key)
            except Exception:
                pass  # theme still applies for this session

    def toggle(self, app) -> str:
        """Switch between dark and light; returns the new theme key."""
        new_key = THEME_LIGHT if self.current == THEME_DARK else THEME_DARK
        self.set_theme(app, new_key)
        return new_key

    # Convenience accessors used by pages ------------------------------

    def token(self, name: str) -> str:
        return token(self.current, name)

    def severity_color(self, severity: str) -> str:
        return severity_color(self.current, severity)

    def chart_palette(self) -> Dict[str, str]:
        return chart_palette(self.current)

    def is_dark(self) -> bool:
        return self.current == THEME_DARK
