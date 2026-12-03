"""Reusable GUI components shared by all DARKSCAN pages.

Small, theme-aware building blocks (stat cards, severity badges, empty
states, separators) so pages do not duplicate styling logic.  ``StatCard``
previously lived in :mod:`darkscan.gui.dashboard` and is re-exported from
here under the same name, so existing imports keep working.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from darkscan.gui.theme import ThemeManager

# ---------------------------------------------------------------------------
# Stat card (moved from dashboard.py — same API)
# ---------------------------------------------------------------------------


class StatCard(QFrame):
    def __init__(self, label: str, value: str = "0", value_class: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("statCard")
        self.setFixedHeight(80)
        v = QVBoxLayout(self)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)
        lab = QLabel(label.upper())
        lab.setObjectName("statLabel")
        v.addWidget(lab)
        self.value_label = QLabel(value)
        self.value_label.setObjectName("statValue" + value_class)
        v.addWidget(self.value_label)

    def set_value(self, value: str) -> None:
        self.value_label.setText(value)


# ---------------------------------------------------------------------------
# Severity badge
# ---------------------------------------------------------------------------

_BADGE_CLASS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Info",
}


class SeverityBadge(QLabel):
    """Small colored pill showing a severity (or ok/warn/plain) state."""

    def __init__(self, severity: str = "", parent=None):
        super().__init__(parent)
        self.setAlignment(Qt.AlignCenter)
        self.set_severity(severity)

    def set_severity(self, severity: str) -> None:
        sev = (severity or "").lower()
        if sev == "ok" or sev == "success":
            self.setText("OK")
            self.setObjectName("badgeOk")
        elif sev == "warn":
            self.setText("WARN")
            self.setObjectName("badgeWarn")
        elif sev == "plain" or sev == "":
            self.setText("—")
            self.setObjectName("badge")
        else:
            self.setText(sev.upper())
            self.setObjectName("badge" + _BADGE_CLASS.get(sev, "Info"))
        # QSS uses objectName selectors; force re-polish.
        self.style().unpolish(self)
        self.style().polish(self)


# ---------------------------------------------------------------------------
# Empty state
# ---------------------------------------------------------------------------


class EmptyState(QFrame):
    """Theme-aware placeholder shown when a view has no data."""

    def __init__(self, title: str, text: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("emptyState")
        self.setMinimumHeight(120)
        v = QVBoxLayout(self)
        v.setAlignment(Qt.AlignCenter)
        v.setSpacing(6)
        t = QLabel(title)
        t.setObjectName("emptyStateTitle")
        t.setAlignment(Qt.AlignCenter)
        v.addWidget(t)
        if text:
            x = QLabel(text)
            x.setObjectName("emptyStateText")
            x.setAlignment(Qt.AlignCenter)
            x.setWordWrap(True)
            v.addWidget(x)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def h_separator() -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.HLine)
    line.setObjectName("sep")
    return line


def section_label(text: str) -> QLabel:
    lab = QLabel(text)
    lab.setObjectName("cardTitle")
    return lab


def make_row(*widgets: QWidget, stretch_last: bool = True) -> QFrame:
    """A horizontal row container for compact layout composition."""
    frame = QFrame()
    h = QHBoxLayout(frame)
    h.setContentsMargins(0, 0, 0, 0)
    for i, w in enumerate(widgets):
        if stretch_last and i == len(widgets) - 1:
            h.addWidget(w, 1)
        else:
            h.addWidget(w)
    return frame


def apply_theme_badges(theme: ThemeManager, *labels: QLabel) -> None:
    """Utility: nothing theme-specific needed for badges (QSS driven),
    kept as a hook for future dynamic styling."""
    return None
