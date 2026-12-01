"""DARKSCAN main window and application bootstrap.

Assembles:
  - Collapsible left sidebar with 12 navigation entries.
  - Top navigation bar with title, subtitle, notification bell.
  - Main content QStackedWidget holding one page per nav entry.
  - Notification area (transient toast).
  - Real-time scanning status indicator.
  - Activity log (shared sink appended to by every page).
  - Bottom status bar (scan status, db path, version).
"""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QStatusBar,
    QTextEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from darkscan import __version__
from darkscan.config import APP_NAME, APP_TAGLINE, APP_TITLE, ASSETS_DIR, Settings, ensure_user_dirs
from darkscan.database import Database
from darkscan.utils.logger import get_logger

log = get_logger()


NAV_ITEMS = [
    ("Dashboard", "dashboard"),
    ("New Scan", "scanner_page"),
    ("File Explorer", "file_explorer"),
    ("Vulnerability Results", "results_page"),
    ("Dependency Analysis", "dependency_page"),
    ("Secret Scanner", "secret_page"),
    ("Scan Comparison", "comparison_page"),
    ("Security Reports", "reports_page"),
    ("Scan History", "history_page"),
    ("Scanner Tools", "tools_page"),
    ("Settings", "settings_page"),
    ("About DARKSCAN", "about_page"),
]


class SidebarButton(QToolButton):
    def __init__(self, label: str, page_key: str, parent=None):
        super().__init__(parent)
        self.setText("  " + label)
        self.setCheckable(True)
        self.setAutoRaise(True)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setMinimumHeight(36)
        self.page_key = page_key


class ActivityLog(QTextEdit):
    """Append-only log area shared across pages."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setObjectName("activityLog")
        self.setMinimumHeight(120)
        self.max_lines = 500

    def append_line(self, text: str, level: str = "INFO") -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        color = {
            "INFO": "#c8d3e0",
            "OK": "#00ff88",
            "WARN": "#ffcc00",
            "ERROR": "#ff0044",
        }.get(level, "#c8d3e0")
        self.append(f'<span style="color:#6b7686">[{ts}]</span> '
                    f'<span style="color:{color}"><b>{level}</b></span> '
                    f'<span style="color:#c8d3e0">{text}</span>')
        # Trim
        doc = self.document()
        if doc.blockCount() > self.max_lines:
            cursor = self.textCursor()
            cursor.movePosition(cursor.Start)
            cursor.movePosition(cursor.Down, cursor.KeepAnchor, doc.blockCount() - self.max_lines)
            cursor.removeSelectedText()


class MainWindow(QMainWindow):
    scan_started = Signal(str)
    scan_finished = Signal(str)

    def __init__(self, settings: Settings, db: Database):
        super().__init__()
        self.settings = settings
        self.db = db
        self.setWindowTitle(APP_TITLE)
        self.resize(1400, 900)
        self.setMinimumSize(1100, 700)
        self.setObjectName("root")

        # Try to load window icon
        icon_path = ASSETS_DIR / "icon.png"
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))

        ensure_user_dirs()

        # Central widget
        central = QWidget()
        central.setObjectName("root")
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Top + middle + bottom layout
        top = self._build_topbar()
        middle = self._build_middle()
        bottom = self._build_statusbar()
        outer.addWidget(top)
        outer.addWidget(middle, 1)
        outer.addWidget(bottom)

        # Notification area (hidden by default)
        self.notification_label = QLabel("", self)
        self.notification_label.setStyleSheet(
            "background:#1b2330;color:#00ff88;padding:8px 16px;border:1px solid #00ff88;border-radius:4px;"
        )
        self.notification_label.hide()
        self.notification_timer = QTimer(self)
        self.notification_timer.setSingleShot(True)
        self.notification_timer.timeout.connect(self.notification_label.hide)

        # Activity log is shared
        self.activity_log.append_line("DARKSCAN ready.", "OK")

        # Wire sidebar
        self._sidebar_buttons: list[SidebarButton] = []
        self._build_sidebar()
        self._current_page_key = "dashboard"

        # Apply stylesheet
        self._apply_styles()

        # Restore last active page
        last = self.db.get_setting("ui.last_page", "dashboard")
        self.navigate_to(last if isinstance(last, str) else "dashboard")

        # Refresh dashboard on startup
        try:
            self.pages["dashboard"].refresh()
        except Exception as exc:
            log.warning("dashboard refresh failed: %s", exc)

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _build_topbar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("topbar")
        bar.setFixedHeight(48)
        h = QHBoxLayout(bar)
        h.setContentsMargins(16, 0, 16, 0)

        title = QLabel(APP_NAME)
        title.setObjectName("topbarTitle")
        subtitle = QLabel("Application Security Intelligence")
        subtitle.setObjectName("topbarSubtitle")
        h.addWidget(title)
        h.addWidget(subtitle)
        h.addStretch(1)

        self.scan_status_indicator = QLabel("● IDLE")
        self.scan_status_indicator.setStyleSheet("color:#6b7686;font-weight:bold;letter-spacing:1px;")
        h.addWidget(self.scan_status_indicator)

        self.notification_bell = QPushButton("Notifications")
        self.notification_bell.setToolTip("View recent notifications")
        self.notification_bell.clicked.connect(lambda: self.show_notification("No new notifications."))
        h.addWidget(self.notification_bell)

        return bar

    def _build_middle(self) -> QWidget:
        middle = QFrame()
        middle.setObjectName("middle")
        h = QHBoxLayout(middle)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)

        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(220)
        sb_layout = QVBoxLayout(self.sidebar)
        sb_layout.setContentsMargins(0, 0, 0, 0)
        sb_layout.setSpacing(0)

        logo = QLabel(APP_NAME)
        logo.setObjectName("sidebarLogo")
        tagline = QLabel(APP_TAGLINE)
        tagline.setObjectName("sidebarTagline")
        tagline.setWordWrap(True)
        sb_layout.addWidget(logo)
        sb_layout.addWidget(tagline)
        sb_layout.addSpacing(12)

        self._sidebar_container = QVBoxLayout()
        self._sidebar_container.setSpacing(2)
        sb_layout.addLayout(self._sidebar_container)
        sb_layout.addStretch(1)

        self.collapse_btn = QPushButton("◀ Collapse")
        self.collapse_btn.clicked.connect(self.toggle_sidebar)
        sb_layout.addWidget(self.collapse_btn)

        # Right area: stacked pages + activity log
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(12, 12, 12, 12)
        right_layout.setSpacing(8)

        self.stack = QStackedWidget()
        right_layout.addWidget(self.stack, 1)

        # Activity log at the bottom
        log_label = QLabel("Activity Log")
        log_label.setObjectName("h2")
        right_layout.addWidget(log_label)
        self.activity_log = ActivityLog()
        right_layout.addWidget(self.activity_log)

        h.addWidget(self.sidebar)
        h.addWidget(right, 1)
        return middle

    def _build_statusbar(self) -> QStatusBar:
        sb = QStatusBar()
        sb.setSizeGripEnabled(False)
        self.status_db_label = QLabel(f"DB: {self.settings.db_path}")
        self.status_version_label = QLabel(f"DARKSCAN v{__version__}")
        self.status_profile_label = QLabel(f"Default profile: {self.settings.default_profile}")
        sb.addWidget(self.status_db_label)
        sb.addWidget(self.status_profile_label)
        sb.addPermanentWidget(self.status_version_label)
        return sb

    def _build_sidebar(self) -> None:
        # Pages are created lazily by importing them here.
        from darkscan.gui.dashboard import DashboardPage
        from darkscan.gui.scanner_page import ScannerPage
        from darkscan.gui.file_explorer import FileExplorerPage
        from darkscan.gui.results_page import ResultsPage
        from darkscan.gui.dependency_page import DependencyPage
        from darkscan.gui.secret_page import SecretPage
        from darkscan.gui.comparison_page import ComparisonPage
        from darkscan.gui.reports_page import ReportsPage
        from darkscan.gui.history_page import HistoryPage
        from darkscan.gui.tools_page import ToolsPage
        from darkscan.gui.settings_page import SettingsPage
        from darkscan.gui.about_page import AboutPage

        ctx = _PageContext(self)
        page_classes = {
            "dashboard": DashboardPage,
            "scanner_page": ScannerPage,
            "file_explorer": FileExplorerPage,
            "results_page": ResultsPage,
            "dependency_page": DependencyPage,
            "secret_page": SecretPage,
            "comparison_page": ComparisonPage,
            "reports_page": ReportsPage,
            "history_page": HistoryPage,
            "tools_page": ToolsPage,
            "settings_page": SettingsPage,
            "about_page": AboutPage,
        }

        self.pages: dict[str, QWidget] = {}
        for label, key in NAV_ITEMS:
            btn = SidebarButton(label, key)
            btn.clicked.connect(lambda _checked=False, k=key: self.navigate_to(k))
            self._sidebar_container.addWidget(btn)
            self._sidebar_buttons.append(btn)
            cls = page_classes[key]
            try:
                page = cls(ctx)
            except Exception as exc:
                log.exception("failed to construct page %s", key)
                page = _ErrorPage(ctx, str(exc))
            self.pages[key] = page
            self.stack.addWidget(page)

    # ------------------------------------------------------------------
    # Navigation
    # ------------------------------------------------------------------

    def navigate_to(self, key: str) -> None:
        if key not in self.pages:
            key = "dashboard"
        self.stack.setCurrentWidget(self.pages[key])
        for btn in self._sidebar_buttons:
            btn.setChecked(btn.page_key == key)
        self._current_page_key = key
        try:
            self.db.set_setting("ui.last_page", key)
        except Exception:
            pass
        page = self.pages[key]
        if hasattr(page, "on_show"):
            try:
                page.on_show()
            except Exception as exc:
                log.warning("on_show failed for %s: %s", key, exc)

    def toggle_sidebar(self) -> None:
        if self.sidebar.isVisible():
            self.sidebar.hide()
            self.collapse_btn.setText("▶ Expand")
        else:
            self.sidebar.show()
            self.collapse_btn.setText("◀ Collapse")

    # ------------------------------------------------------------------
    # Status & notifications
    # ------------------------------------------------------------------

    def set_scan_status(self, text: str, color: str = "#6b7686") -> None:
        self.scan_status_indicator.setText(text)
        self.scan_status_indicator.setStyleSheet(
            f"color:{color};font-weight:bold;letter-spacing:1px;"
        )

    def show_notification(self, message: str, *, duration_ms: int = 4000) -> None:
        self.notification_label.setText(message)
        self.notification_label.adjustSize()
        self.notification_label.move(40, 60)
        self.notification_label.show()
        self.notification_timer.start(duration_ms)

    def log_activity(self, text: str, level: str = "INFO") -> None:
        self.activity_log.append_line(text, level)

    # ------------------------------------------------------------------
    # Settings updates
    # ------------------------------------------------------------------

    def apply_settings(self, new_settings: Settings) -> None:
        self.settings = new_settings
        self.status_db_label.setText(f"DB: {new_settings.db_path}")
        self.status_profile_label.setText(f"Default profile: {new_settings.default_profile}")
        # Re-init logger level
        get_logger(new_settings.log_verbosity)
        self.log_activity(f"Settings updated. Default profile: {new_settings.default_profile}", "OK")

    # ------------------------------------------------------------------
    # Stylesheet
    # ------------------------------------------------------------------

    def _apply_styles(self) -> None:
        qss_path = Path(__file__).parent / "styles.qss"
        if qss_path.exists():
            try:
                self.setStyleSheet(qss_path.read_text(encoding="utf-8"))
            except Exception as exc:
                log.warning("failed to load QSS: %s", exc)

    # ------------------------------------------------------------------
    # Window close
    # ------------------------------------------------------------------

    def closeEvent(self, event) -> None:
        try:
            self.db.set_setting("ui.last_page", self._current_page_key)
        except Exception:
            pass
        super().closeEvent(event)


# ---------------------------------------------------------------------------
# Page context: shared bridge between MainWindow and pages
# ---------------------------------------------------------------------------


class _PageContext:
    """A small facade passed to every page so it can talk to the app."""

    def __init__(self, main_window: MainWindow):
        self.main_window = main_window

    @property
    def db(self) -> Database:
        return self.main_window.db

    @property
    def settings(self) -> Settings:
        return self.main_window.settings

    def set_settings(self, new: Settings) -> None:
        self.main_window.apply_settings(new)

    def log(self, text: str, level: str = "INFO") -> None:
        self.main_window.log_activity(text, level)

    def notify(self, message: str, duration_ms: int = 4000) -> None:
        self.main_window.show_notification(message, duration_ms=duration_ms)

    def set_status(self, text: str, color: str = "#6b7686") -> None:
        self.main_window.set_scan_status(text, color)

    def navigate(self, key: str) -> None:
        self.main_window.navigate_to(key)

    def open_scan_in_results(self, scan_id: str) -> None:
        """Switch to the Vulnerability Results page with a scan loaded."""
        self.navigate("results_page")
        page = self.main_window.pages.get("results_page")
        if page and hasattr(page, "load_scan"):
            page.load_scan(scan_id)


class _ErrorPage(QWidget):
    """Fallback page if a normal page fails to construct."""

    def __init__(self, ctx, message: str):
        super().__init__()
        layout = QVBoxLayout(self)
        title = QLabel("Page failed to load")
        title.setObjectName("h1")
        layout.addWidget(title)
        body = QLabel(message)
        body.setWordWrap(True)
        layout.addWidget(body)
        layout.addStretch(1)


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------


def run_app() -> int:
    """Application entry point. Returns the Qt exit code."""
    # Detect display
    if not sys.platform.startswith("linux") or not _have_display():
        # Still try — Qt may use offscreen platform.
        pass

    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    # High-DPI
    try:
        app.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    except Exception:
        pass

    ensure_user_dirs()

    # Load settings from DB
    db = Database()
    saved = db.get_setting("settings", {})
    settings = Settings.from_dict(saved if isinstance(saved, dict) else {})

    window = MainWindow(settings, db)
    window.show()
    return app.exec()


def _have_display() -> bool:
    import os
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
