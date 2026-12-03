"""DARKSCAN main window and application bootstrap.

Assembles:
  - Scrollable left sidebar with the full security-platform navigation
    (20 entries organized in sections; planned features are clearly
    labelled by their pages, never faked).
  - Top navigation bar with logo, workspace indicator, global search,
    notification bell, theme toggle, settings shortcut, version and
    real-time scan status.
  - Main content QStackedWidget holding one page per nav entry.
  - Notification area (transient toast).
  - Activity log (shared sink appended to by every page).
  - Bottom status bar (scan status, db path, version).

The theme is managed centrally by :mod:`darkscan.gui.theme` and applied to
the whole application; switching themes never interrupts scans or loses
user data.
"""

from __future__ import annotations

import sys
from datetime import datetime

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QPushButton,
    QScrollArea,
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
from darkscan.gui.theme import ThemeManager, theme_label
from darkscan.utils.logger import get_logger

log = get_logger()

# Sidebar navigation: (section header or None, [(label, page_key), ...]).
# Order follows the platform navigation spec.  "Code Security" maps to the
# existing results page (renamed in the UI only); "File Explorer" and
# "Scanner Tools" are long-standing DARKSCAN features kept under WORKSPACE.
NAV_SECTIONS = [
    (None, [
        ("Dashboard", "dashboard"),
        ("Scanner", "scanner_page"),
    ]),
    ("FINDINGS", [
        ("Code Security", "results_page"),
        ("Vulnerability Intelligence", "vuln_intel"),
        ("Dependency Security", "dependency_page"),
        ("Secrets Scanner", "secret_page"),
    ]),
    ("ASSESSMENT", [
        ("API Security", "api_security"),
        ("Web Security (DAST)", "web_security"),
        ("Attack Surface", "attack_surface"),
        ("Container Security", "container_security"),
        ("Cloud Security", "cloud_security"),
    ]),
    ("INTELLIGENCE", [
        ("AI Security Assistant", "ai_assistant"),
    ]),
    ("HISTORY", [
        ("Scan History", "history_page"),
        ("Scan Comparison", "comparison_page"),
    ]),
    ("OUTPUT", [
        ("Reports", "reports_page"),
        ("Compliance", "compliance"),
    ]),
    ("APPLICATION", [
        ("Settings", "settings_page"),
        ("About DARKSCAN", "about_page"),
    ]),
    ("WORKSPACE", [
        ("File Explorer", "file_explorer"),
        ("Scanner Tools", "tools_page"),
    ]),
]

NAV_ITEMS = [(label, key) for _, items in NAV_SECTIONS for label, key in items]


class SidebarButton(QToolButton):
    def __init__(self, label: str, page_key: str, parent=None):
        super().__init__(parent)
        self.setText("  " + label)
        self.setCheckable(True)
        self.setAutoRaise(True)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setMinimumHeight(32)
        self.page_key = page_key


class ActivityLog(QTextEdit):
    """Append-only log area shared across pages (theme-aware colors)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setObjectName("activityLog")
        self.setMinimumHeight(110)
        self.max_lines = 400
        # Append-only log: undo/redo is useless here and its unbounded stack
        # made long sessions laggy. maximumBlockCount now trims the oldest
        # lines natively (the old per-append Python trim was O(n) work).
        self.setUndoRedoEnabled(False)
        self.document().setMaximumBlockCount(self.max_lines)

    def append_line(self, text: str, level: str = "INFO") -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        palette = {
            "INFO": "#c8d3e0",
            "OK": "#00ff88",
            "WARN": "#ffcc00",
            "ERROR": "#ff0044",
        }
        color = palette.get(level, "#c8d3e0")
        self.append(f'<span style="color:#6b7686">[{ts}]</span> '
                    f'<span style="color:{color}"><b>{level}</b></span> '
                    f'<span style="color:#c8d3e0">{text}</span>')


class MainWindow(QMainWindow):
    scan_started = Signal(str)
    scan_finished = Signal(str)

    def __init__(self, settings: Settings, db: Database):
        super().__init__()
        self.settings = settings
        self.db = db
        self.setWindowTitle(APP_TITLE)
        self.resize(1440, 920)
        self.setMinimumSize(1100, 700)
        self.setObjectName("root")

        # Theme manager (single source of truth, persisted in the DB)
        self.theme_manager = ThemeManager(db=db, settings=settings)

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

        # Wire sidebar + pages
        self._sidebar_buttons: list[SidebarButton] = []
        self._build_sidebar()
        self._current_page_key = "dashboard"

        # Apply stylesheet through the theme manager
        self._apply_styles()

        # Workspace indicator: most recent scan's project (if any)
        self._update_workspace_label()

        # Restore last active page
        last = self.db.get_setting("ui.last_page", "dashboard")
        self.navigate_to(last if isinstance(last, str) else "dashboard")

        # Refresh dashboard on startup
        try:
            self.pages["dashboard"].refresh()
        except Exception as exc:
            log.warning("dashboard refresh failed: %s", exc)

        self._install_shortcuts()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _build_topbar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("topbar")
        bar.setFixedHeight(52)
        h = QHBoxLayout(bar)
        h.setContentsMargins(16, 0, 16, 0)
        h.setSpacing(8)

        title = QLabel(APP_NAME)
        title.setObjectName("topbarTitle")
        h.addWidget(title)

        # Workspace / current project indicator
        self.workspace_label = QLabel("Workspace: —")
        self.workspace_label.setObjectName("topbarSubtitle")
        self.workspace_label.setToolTip("Most recently scanned project")
        h.addWidget(self.workspace_label)
        h.addStretch(1)

        # Global search (real search over scan history)
        self.global_search = QLineEdit()
        self.global_search.setObjectName("globalSearch")
        self.global_search.setPlaceholderText("Search scans…  (Ctrl+K)")
        self.global_search.setClearButtonEnabled(True)
        self.global_search.returnPressed.connect(self._global_search)
        h.addWidget(self.global_search, 0)

        self.scan_status_indicator = QLabel("● IDLE")
        self.scan_status_indicator.setStyleSheet("color:#6b7686;font-weight:bold;letter-spacing:1px;")
        h.addWidget(self.scan_status_indicator)

        self.notification_bell = QToolButton()
        self.notification_bell.setObjectName("topbarButton")
        self.notification_bell.setText("Notifications")
        self.notification_bell.setToolTip("Recent application events")
        self.notification_bell.clicked.connect(self._show_events_menu)
        h.addWidget(self.notification_bell)

        self.theme_toggle = QToolButton()
        self.theme_toggle.setObjectName("topbarButton")
        self._update_theme_toggle_text()
        self.theme_toggle.setToolTip("Switch between dark and light theme (Ctrl+T)")
        self.theme_toggle.clicked.connect(self._toggle_theme)
        h.addWidget(self.theme_toggle)

        self.settings_shortcut = QToolButton()
        self.settings_shortcut.setObjectName("topbarButton")
        self.settings_shortcut.setText("Settings")
        self.settings_shortcut.setToolTip("Open application settings")
        self.settings_shortcut.clicked.connect(lambda: self.navigate_to("settings_page"))
        h.addWidget(self.settings_shortcut)

        version = QLabel(f"v{__version__}")
        version.setObjectName("topbarVersion")
        version.setToolTip("Application version")
        h.addWidget(version)

        return bar

    def _build_middle(self) -> QWidget:
        middle = QFrame()
        middle.setObjectName("middle")
        h = QHBoxLayout(middle)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)

        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(230)
        sb_outer = QVBoxLayout(self.sidebar)
        sb_outer.setContentsMargins(0, 0, 0, 0)
        sb_outer.setSpacing(0)

        logo = QLabel(APP_NAME)
        logo.setObjectName("sidebarLogo")
        tagline = QLabel(APP_TAGLINE)
        tagline.setObjectName("sidebarTagline")
        tagline.setWordWrap(True)
        sb_outer.addWidget(logo)
        sb_outer.addWidget(tagline)
        sb_outer.addSpacing(6)

        # Scrollable navigation (20 entries need scrolling on small screens)
        scroll = QScrollArea()
        scroll.setObjectName("sidebarScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        nav_holder = QWidget()
        self._sidebar_container = QVBoxLayout(nav_holder)
        self._sidebar_container.setContentsMargins(0, 0, 0, 8)
        self._sidebar_container.setSpacing(1)
        scroll.setWidget(nav_holder)
        sb_outer.addWidget(scroll, 1)

        self.collapse_btn = QPushButton("◀ Collapse")
        self.collapse_btn.setObjectName("ghost")
        self.collapse_btn.clicked.connect(self.toggle_sidebar)
        sb_outer.addWidget(self.collapse_btn)

        # Slim rail button living OUTSIDE the sidebar: the in-panel Collapse
        # button hides together with the panel, so once collapsed there was
        # previously no way to bring the panel back.
        self.expand_rail_btn = QPushButton("▶")
        self.expand_rail_btn.setObjectName("ghost")
        self.expand_rail_btn.setFixedWidth(18)
        self.expand_rail_btn.clicked.connect(self.toggle_sidebar)
        self.expand_rail_btn.setVisible(False)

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

        h.addWidget(self.expand_rail_btn)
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
        from darkscan.gui.vuln_intel_page import VulnIntelPage
        from darkscan.gui.dependency_page import DependencyPage
        from darkscan.gui.secret_page import SecretPage
        from darkscan.gui.api_security_page import ApiSecurityPage
        from darkscan.gui.web_security_page import WebSecurityPage
        from darkscan.gui.attack_surface_page import AttackSurfacePage
        from darkscan.gui.container_security_page import ContainerSecurityPage
        from darkscan.gui.cloud_security_page import CloudSecurityPage
        from darkscan.gui.ai_assistant_page import AiAssistantPage
        from darkscan.gui.comparison_page import ComparisonPage
        from darkscan.gui.reports_page import ReportsPage
        from darkscan.gui.compliance_page import CompliancePage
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
            "vuln_intel": VulnIntelPage,
            "dependency_page": DependencyPage,
            "secret_page": SecretPage,
            "api_security": ApiSecurityPage,
            "web_security": WebSecurityPage,
            "attack_surface": AttackSurfacePage,
            "container_security": ContainerSecurityPage,
            "cloud_security": CloudSecurityPage,
            "ai_assistant": AiAssistantPage,
            "comparison_page": ComparisonPage,
            "reports_page": ReportsPage,
            "compliance": CompliancePage,
            "history_page": HistoryPage,
            "tools_page": ToolsPage,
            "settings_page": SettingsPage,
            "about_page": AboutPage,
        }

        self.pages: dict[str, QWidget] = {}
        # Stack widgets actually added to the QStackedWidget: every page lives
        # inside its own scroll container so a page taller than the viewport
        # SCROLLS instead of being compressed (which previously crushed form
        # rows on the Settings page into overlapping text).
        self._stack_widgets: dict[str, QWidget] = {}
        for section, items in NAV_SECTIONS:
            if section:
                head = QLabel(section)
                head.setObjectName("sidebarSection")
                self._sidebar_container.addWidget(head)
            for label, key in items:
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
                container = QScrollArea()
                container.setObjectName("pageScroll")
                container.setWidgetResizable(True)
                container.setFrameShape(QFrame.NoFrame)
                container.setWidget(page)
                self._stack_widgets[key] = container
                self.stack.addWidget(container)
        self._sidebar_container.addStretch(1)

    # ------------------------------------------------------------------
    # Top bar actions
    # ------------------------------------------------------------------

    def _update_workspace_label(self) -> None:
        try:
            latest = self.db.list_scans(limit=1)
            if latest:
                name = latest[0].project_name
                status = latest[0].status
                suffix = "" if status == "success" else f" ({status})"
                self.workspace_label.setText(f"Workspace: {name}{suffix}")
            else:
                self.workspace_label.setText("Workspace: —")
        except Exception:
            self.workspace_label.setText("Workspace: —")

    def set_workspace(self, name: str) -> None:
        self.workspace_label.setText(f"Workspace: {name}")

    def _global_search(self) -> None:
        """Search scan history by project name/path/ID; offer matches."""
        query = self.global_search.text().strip()
        if not query:
            return
        try:
            matches = self.db.list_scans(limit=200, search=query)
        except Exception as exc:
            self.log_activity(f"Search failed: {exc}", "ERROR")
            return
        menu = QMenu(self)
        if not matches:
            menu.addAction(f"No scans matching “{query}”").setEnabled(False)
        else:
            for s in matches[:12]:
                label = f"{s.project_name} — {s.finished_at[:19]} ({s.status})"
                menu.addAction(label, lambda sid=s.scan_id: self._open_search_result(sid))
            if len(matches) > 12:
                menu.addAction(f"… {len(matches) - 12} more (open Scan History)").setEnabled(False)
            menu.addSeparator()
            menu.addAction("Open Scan History", lambda: self.navigate_to("history_page"))
        menu.exec(self.global_search.mapToGlobal(self.global_search.rect().bottomLeft()))

    def _open_search_result(self, scan_id: str) -> None:
        self.db.set_setting("ui.last_scan_id", scan_id)
        self.ctx_open_scan(scan_id)

    def ctx_open_scan(self, scan_id: str) -> None:
        page = self.pages.get("results_page")
        self.navigate_to("results_page")
        if page and hasattr(page, "load_scan"):
            try:
                page.load_scan(scan_id)
            except Exception as exc:
                self.log_activity(f"Could not load scan: {exc}", "ERROR")

    def _show_events_menu(self) -> None:
        menu = QMenu(self)
        try:
            events = self.db.recent_events(limit=15)
        except Exception:
            events = []
        if not events:
            menu.addAction("No application events yet.").setEnabled(False)
        else:
            for e in events:
                ts = (e.get("ts") or "")[:19].replace("T", " ")
                menu.addAction(f"[{e.get('kind','INFO')}] {ts} — {e.get('text','')}").setEnabled(False)
        menu.addSeparator()
        menu.addAction("Open Activity Log (Dashboard)", lambda: self.navigate_to("dashboard"))
        menu.exec(self.notification_bell.mapToGlobal(self.notification_bell.rect().bottomLeft()))

    def _toggle_theme(self) -> None:
        app = QApplication.instance()
        if app is None:
            return
        new_key = self.theme_manager.toggle(app)
        self._update_theme_toggle_text()
        self.log_activity(f"Theme switched to {theme_label(new_key)}.", "OK")
        try:
            self.db.log_event("SETTINGS", f"Theme switched to {theme_label(new_key)}")
        except Exception:
            pass

    def _update_theme_toggle_text(self) -> None:
        key = self.theme_manager.current
        self.theme_toggle.setText("Theme: Light" if key == "darkscan-dark" else "Theme: Dark")

    # ------------------------------------------------------------------
    # Keyboard shortcuts
    # ------------------------------------------------------------------

    def _install_shortcuts(self) -> None:
        QShortcut(QKeySequence("Ctrl+K"), self, self._focus_search)
        QShortcut(QKeySequence("Ctrl+T"), self, self._toggle_theme)
        QShortcut(QKeySequence("F5"), self, self._refresh_current_page)
        nav_keys = [key for _, key in NAV_ITEMS]
        for i in range(10):
            seq = QKeySequence(f"Ctrl+{i if i > 0 else 0}")
            QShortcut(seq, self, lambda idx=i: self._nav_by_index(idx))

    def _focus_search(self) -> None:
        self.global_search.setFocus()
        self.global_search.selectAll()

    def _refresh_current_page(self) -> None:
        page = self.pages.get(self._current_page_key)
        if page and hasattr(page, "refresh"):
            try:
                page.refresh()
            except Exception as exc:
                log.warning("refresh failed for %s: %s", self._current_page_key, exc)

    def _nav_by_index(self, idx: int) -> None:
        keys = [key for _, key in NAV_ITEMS]
        if 0 <= idx < len(keys):
            self.navigate_to(keys[idx])

    # ------------------------------------------------------------------
    # Navigation
    # ------------------------------------------------------------------

    def navigate_to(self, key: str) -> None:
        if key not in self.pages:
            key = "dashboard"
        self.stack.setCurrentWidget(self._stack_widgets.get(key, self.pages[key]))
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
            self.expand_rail_btn.setVisible(True)
        else:
            self.sidebar.show()
            self.collapse_btn.setText("◀ Collapse")
            self.expand_rail_btn.setVisible(False)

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
        # Follow a theme change made in Settings
        if new_settings.theme in ("darkscan-dark", "darkscan-light") and \
                new_settings.theme != self.theme_manager.current:
            app = QApplication.instance()
            if app is not None:
                self.theme_manager.set_theme(app, new_settings.theme)
                self._update_theme_toggle_text()
        self.log_activity(f"Settings updated. Default profile: {new_settings.default_profile}", "OK")
        try:
            self.db.log_event("SETTINGS", "Application settings saved")
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Stylesheet
    # ------------------------------------------------------------------

    def _apply_styles(self) -> None:
        app = QApplication.instance()
        if app is not None:
            ok = self.theme_manager.apply(app)
            if not ok:
                log.warning("failed to apply theme stylesheet")
        self._update_theme_toggle_text()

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

    @property
    def theme(self) -> ThemeManager:
        return self.main_window.theme_manager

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
        """Switch to the Code Security page with a scan loaded."""
        self.main_window.ctx_open_scan(scan_id)

    def set_workspace(self, name: str) -> None:
        self.main_window.set_workspace(name)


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
