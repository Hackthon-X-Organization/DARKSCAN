"""Dashboard page — security metrics, theme-aware charts, recent activity.

All statistics are computed from the real DARKSCAN database (no demo data).
Charts re-color on theme change; every metric has a live refresh path.
"""

from __future__ import annotations

from PySide6.QtCharts import (
    QBarCategoryAxis,
    QBarSeries,
    QBarSet,
    QChart,
    QChartView,
    QLineSeries,
    QPieSeries,
    QValueAxis,
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from darkscan.config import PROFILE_DEEP, PROFILE_QUICK, PROFILE_STANDARD
from darkscan.gui.widgets import StatCard  # re-exported for compat
from darkscan.utils.helpers import format_duration, format_timestamp


class DashboardPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        layout = QVBoxLayout(self)

        # Header row
        head = QHBoxLayout()
        title = QLabel("DASHBOARD")
        title.setObjectName("h1")
        head.addWidget(title)
        head.addStretch(1)
        self.btn_quick = QPushButton("Quick Scan")
        self.btn_quick.clicked.connect(lambda: self._start_scan(PROFILE_QUICK))
        self.btn_standard = QPushButton("Standard Scan")
        self.btn_standard.clicked.connect(lambda: self._start_scan(PROFILE_STANDARD))
        self.btn_deep = QPushButton("Deep Scan")
        self.btn_deep.clicked.connect(lambda: self._start_scan(PROFILE_DEEP))
        self.btn_new = QPushButton("Start New Scan")
        self.btn_new.setObjectName("primary")
        self.btn_new.clicked.connect(lambda: self.ctx.navigate("scanner_page"))
        self.btn_reports = QPushButton("View All Reports")
        self.btn_reports.clicked.connect(lambda: self.ctx.navigate("reports_page"))
        for b in (self.btn_quick, self.btn_standard, self.btn_deep, self.btn_new, self.btn_reports):
            head.addWidget(b)
        layout.addLayout(head)

        # Stat cards (2 rows x 5)
        cards_row = QGridLayout()
        cards_row.setSpacing(8)
        self.card_total_scans = StatCard("Total Scans")
        self.card_files_analyzed = StatCard("Files Analyzed")
        self.card_total_vulns = StatCard("Total Vulnerabilities", value_class="High")
        self.card_risk_score = StatCard("Risk Score (latest)")
        self.card_open = StatCard("Open Findings", value_class="Critical")
        self.card_resolved = StatCard("Resolved Findings", value_class="Low")
        self.card_critical = StatCard("Critical", value_class="Critical")
        self.card_high = StatCard("High", value_class="High")
        self.card_medium = StatCard("Medium", value_class="Medium")
        self.card_low = StatCard("Low + Info", value_class="Low")
        cards = [
            self.card_total_scans, self.card_files_analyzed, self.card_total_vulns,
            self.card_risk_score, self.card_open,
            self.card_resolved, self.card_critical, self.card_high,
            self.card_medium, self.card_low,
        ]
        for i, c in enumerate(cards):
            cards_row.addWidget(c, i // 5, i % 5)
        layout.addLayout(cards_row)

        # Charts row 1: severity pie + score history
        charts1 = QHBoxLayout()
        charts1.setSpacing(8)
        self.severity_chart = self._blank_chart("Severity Distribution")
        self.severity_view = self._chart_view(self.severity_chart)
        charts1.addWidget(self.severity_view, 1)
        self.score_chart = self._blank_chart("Security Score History")
        self.score_view = self._chart_view(self.score_chart)
        charts1.addWidget(self.score_view, 1)
        layout.addLayout(charts1, 2)

        # Charts row 2: findings trend + scanner performance
        charts2 = QHBoxLayout()
        charts2.setSpacing(8)
        self.trend_chart = self._blank_chart("Findings per Scan")
        self.trend_view = self._chart_view(self.trend_chart)
        charts2.addWidget(self.trend_view, 1)
        self.scanner_chart = self._blank_chart("Findings by Scanner Engine")
        self.scanner_view = self._chart_view(self.scanner_chart)
        charts2.addWidget(self.scanner_view, 1)
        layout.addLayout(charts2, 2)

        # Bottom: recent scans + recent findings/events side by side
        bottom = QHBoxLayout()
        self.recent_table = QTableWidget(0, 6)
        self.recent_table.setHorizontalHeaderLabels(
            ["Project", "Date", "Duration", "Findings", "Score", "Status"])
        self.recent_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.recent_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.recent_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.recent_table.setMinimumHeight(150)
        self.recent_table.clicked.connect(self._open_recent_scan)
        bottom.addWidget(self.recent_table, 3)

        activity_frame = QFrame()
        activity_frame.setObjectName("pageCard")
        av = QVBoxLayout(activity_frame)
        av.setContentsMargins(10, 8, 10, 8)
        av.addWidget(self._panel_label("Recent Activity"))
        self.activity_view = QLabel("No activity yet.")
        self.activity_view.setObjectName("muted")
        self.activity_view.setWordWrap(True)
        self.activity_view.setTextFormat(Qt.RichText)
        av.addWidget(self.activity_view, 1)
        bottom.addWidget(activity_frame, 2)
        layout.addLayout(bottom, 1)

        self.refresh()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _blank_chart(self, title: str) -> QChart:
        chart = QChart()
        chart.setTitle(title)
        chart.legend().setAlignment(Qt.AlignRight)
        chart.setBackgroundVisible(False)
        return chart

    def _reset_chart(self, chart: QChart) -> None:
        """Remove all series AND axes so repeated refresh() calls cannot
        accumulate duplicate axes (previously every refresh stacked another
        Y-axis on the left, printing overlapping axis titles)."""
        chart.removeAllSeries()
        for axis in list(chart.axes()):
            chart.removeAxis(axis)

    def _apply_chart_theme(self, chart: QChart, pal: dict) -> None:
        """Make the chart chrome follow the active DARKSCAN theme instead of
        the OS palette (which left light plot areas on the dark theme)."""
        chart.setPlotAreaBackgroundBrush(QColor(pal["surface"]))
        chart.setPlotAreaBackgroundVisible(True)
        chart.setTitleBrush(QColor(pal["text"]))
        try:
            chart.legend().setLabelColor(QColor(pal["text"]))
        except Exception:
            pass

    def _chart_view(self, chart: QChart) -> QChartView:
        view = QChartView(chart)
        view.setRenderHint(QPainter.Antialiasing)
        view.setMinimumHeight(180)
        return view

    def _apply_view_theme(self, pal: dict) -> None:
        """The QChartView canvas paints with the OS palette base color unless
        told otherwise — force the theme surface color so charts blend into
        the dark UI."""
        for view in (self.severity_view, self.score_view, self.trend_view,
                     self.scanner_view):
            view.setBackgroundBrush(QColor(pal["surface"]))

    def _panel_label(self, text: str) -> QLabel:
        lab = QLabel(text)
        lab.setObjectName("cardTitle")
        return lab

    def _style_axes(self, chart: QChart, pal: dict) -> None:
        try:
            for axis in chart.axes():
                axis.setLabelColor(QColor(pal["muted"]))
                if hasattr(axis, "setGridLineColor"):
                    axis.setGridLineColor(QColor(pal["border"]))
                if hasattr(axis, "setLineColor"):
                    axis.setLineVisible(False)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Data refresh
    # ------------------------------------------------------------------

    def refresh(self) -> None:
        pal = self.ctx.theme.chart_palette()
        self._apply_view_theme(pal)
        try:
            scans = self.ctx.db.list_scans(limit=100)
        except Exception as exc:
            self.ctx.log(f"Failed to load scans: {exc}", "ERROR")
            scans = []

        total_disc = sum(s.files_discovered for s in scans)
        total_anal = sum(s.files_analyzed for s in scans)
        total_crit = sum(s.findings_critical for s in scans)
        total_high = sum(s.findings_high for s in scans)
        total_med = sum(s.findings_medium for s in scans)
        total_low = sum(s.findings_low + s.findings_informational for s in scans)
        total_vulns = total_crit + total_high + total_med + total_low

        self.card_total_scans.set_value(str(len(scans)))
        self.card_files_analyzed.set_value(str(total_anal))
        self.card_total_vulns.set_value(str(total_vulns))
        self.card_risk_score.set_value(f"{scans[0].security_score}/100" if scans else "—")
        self.card_critical.set_value(str(total_crit))
        self.card_high.set_value(str(total_high))
        self.card_medium.set_value(str(total_med))
        self.card_low.set_value(str(total_low))

        # Open vs resolved across the WHOLE history (from findings table).
        try:
            status_counts = self.ctx.db.finding_status_counts()
        except Exception:
            status_counts = {}
        open_count = status_counts.get("open", 0)
        resolved = (status_counts.get("fixed", 0) + status_counts.get("false_positive", 0)
                    + status_counts.get("accepted_risk", 0))
        self.card_open.set_value(str(open_count))
        self.card_resolved.set_value(str(resolved))

        # Severity pie
        self._reset_chart(self.severity_chart)
        self._apply_chart_theme(self.severity_chart, pal)
        series = QPieSeries()
        slices_data = [
            ("Critical", total_crit, pal["critical"]),
            ("High", total_high, pal["high"]),
            ("Medium", total_med, pal["medium"]),
            ("Low+Info", total_low, pal["low"]),
        ]
        for name, val, color in slices_data:
            if val > 0:
                slice_ = series.append(f"{name} ({val})", val)
                slice_.setBrush(QColor(color))
                slice_.setLabelColor(QColor(pal["text"]))
        self.severity_chart.addSeries(series)

        # Score history + findings trend (chronological)
        try:
            history = self.ctx.db.score_history(limit=30)
        except Exception:
            history = []
        self._reset_chart(self.score_chart)
        self._reset_chart(self.trend_chart)
        self._apply_chart_theme(self.score_chart, pal)
        self._apply_chart_theme(self.trend_chart, pal)
        if history:
            score_series = QLineSeries()
            score_series.setName("Score")
            trend_series = QLineSeries()
            trend_series.setName("Findings")
            for i, h in enumerate(history):
                score_series.append(i + 1, h["security_score"])
                trend_series.append(i + 1, h["total_findings"])
            score_series.setColor(QColor(pal["accent"]))
            trend_series.setColor(QColor(pal["accent2"]))
            self.score_chart.addSeries(score_series)
            self.trend_chart.addSeries(trend_series)
            max_findings = max(h["total_findings"] for h in history)
            # Each chart gets exactly ONE y-axis with the correct domain:
            # the score is 0-100, the findings count has its own scale.
            for chart, s, y_max, y_title in (
                (self.score_chart, score_series, 100, "Score"),
                (self.trend_chart, trend_series, max(1, max_findings), "Findings"),
            ):
                axis_y = QValueAxis()
                axis_y.setRange(0, y_max)
                axis_y.setLabelFormat("%d")
                axis_y.setTitleText(y_title)
                chart.addAxis(axis_y, Qt.AlignLeft)
                s.attachAxis(axis_y)
                axis_x = QValueAxis()
                axis_x.setRange(1, max(2, len(history)))
                axis_x.setLabelFormat("%d")
                axis_x.setTitleText("Scan #")
                chart.addAxis(axis_x, Qt.AlignBottom)
                s.attachAxis(axis_x)
                self._style_axes(chart, pal)

        # Scanner performance
        self._reset_chart(self.scanner_chart)
        self._apply_chart_theme(self.scanner_chart, pal)
        try:
            by_scanner = self.ctx.db.findings_by_scanner(limit=8)
        except Exception:
            by_scanner = []
        if by_scanner:
            bar_set = QBarSet("findings")
            bar_set.setColor(QColor(pal["accent2"]))
            labels = []
            for row in by_scanner:
                bar_set.append(int(row["c"]))
                labels.append(row["scanner"][:14])
            bar_series = QBarSeries()
            bar_series.append(bar_set)
            self.scanner_chart.addSeries(bar_series)
            axis_x = QBarCategoryAxis()
            axis_x.append(labels or ["(none)"])
            self.scanner_chart.addAxis(axis_x, Qt.AlignBottom)
            bar_series.attachAxis(axis_x)
            axis_y = QValueAxis()
            axis_y.setLabelFormat("%d")
            self.scanner_chart.addAxis(axis_y, Qt.AlignLeft)
            bar_series.attachAxis(axis_y)
            self._style_axes(self.scanner_chart, pal)

        # Recent scans table
        self.recent_table.setRowCount(min(len(scans), 12))
        for row, s in enumerate(scans[:12]):
            total = (s.findings_critical + s.findings_high + s.findings_medium
                     + s.findings_low + s.findings_informational)
            items = [
                s.project_name,
                format_timestamp(s.finished_at),
                format_duration(s.duration_seconds),
                str(total),
                f"{s.security_score}/100" if s.status == "success" else "—",
                s.status,
            ]
            for col, txt in enumerate(items):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, s.scan_id)
                if col == 5 and s.status != "success":
                    from PySide6.QtGui import QBrush
                    item.setForeground(QBrush(QColor(pal["critical"])))
                elif col == 4 and s.status == "success":
                    from PySide6.QtGui import QBrush
                    color = pal["accent"] if s.security_score >= 80 else (
                        pal["medium"] if s.security_score >= 60 else pal["critical"])
                    item.setForeground(QBrush(QColor(color)))
                self.recent_table.setItem(row, col, item)
        self.recent_table.resizeColumnsToContents()
        if not scans:
            self.recent_table.setRowCount(0)

        # Recent activity panel
        self._refresh_activity(pal)

    def _refresh_activity(self, pal: dict) -> None:
        parts = []
        try:
            for f in self.ctx.db.recent_findings(limit=6):
                sev = f.get("severity", "informational")
                color = pal.get(sev if sev != "informational" else "info", "#888888")
                title = (f.get("title") or "")[:60]
                proj = f.get("project_name") or "?"
                parts.append(
                    f"<div>▸ <span style='color:{color}'>{sev.upper()}</span> "
                    f"{title} <span style='color:{pal['muted']}'>({proj})</span></div>")
        except Exception:
            pass
        try:
            for e in self.ctx.db.recent_events(limit=5):
                ts = (e.get("ts") or "")[11:19]
                parts.append(
                    f"<div style='color:{pal['muted']}'>[{ts}] "
                    f"{e.get('kind','')}: {e.get('text','')}</div>")
        except Exception:
            pass
        self.activity_view.setText("".join(parts) or "No activity yet.")

    def _open_recent_scan(self, index) -> None:
        item = self.recent_table.item(index.row(), 0)
        if item is None:
            return
        scan_id = item.data(Qt.UserRole)
        if scan_id:
            self.ctx.open_scan_in_results(scan_id)

    def _start_scan(self, profile: str) -> None:
        from PySide6.QtWidgets import QFileDialog
        path = QFileDialog.getExistingDirectory(self, "Select project folder")
        if not path:
            return
        self.ctx.navigate("scanner_page")
        page = self.ctx.main_window.pages.get("scanner_page")
        if page and hasattr(page, "start_scan_for_path"):
            page.start_scan_for_path(path, profile)

    def on_show(self) -> None:
        self.refresh()
