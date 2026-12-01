"""Dashboard page — statistics cards, charts, recent scans, quick actions."""

from __future__ import annotations


from PySide6.QtCharts import QBarCategoryAxis, QBarSeries, QBarSet, QChart, QChartView, QPieSeries, QValueAxis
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
from darkscan.utils.helpers import format_duration, format_timestamp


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

        # Stat cards row
        cards_row = QGridLayout()
        cards_row.setSpacing(8)
        self.card_total_scans = StatCard("Total Scans")
        self.card_files_discovered = StatCard("Files Discovered")
        self.card_files_analyzed = StatCard("Files Analyzed")
        self.card_critical = StatCard("Critical", value_class="Critical")
        self.card_high = StatCard("High", value_class="High")
        self.card_medium = StatCard("Medium", value_class="Medium")
        self.card_low = StatCard("Low", value_class="Low")
        self.card_info = StatCard("Informational", value_class="Info")
        cards = [
            self.card_total_scans, self.card_files_discovered, self.card_files_analyzed, self.card_critical,
            self.card_high, self.card_medium, self.card_low, self.card_info,
        ]
        for i, c in enumerate(cards):
            cards_row.addWidget(c, i // 4, i % 4)
        layout.addLayout(cards_row)

        # Charts row
        charts_row = QHBoxLayout()
        charts_row.setSpacing(8)
        self.severity_pie = self._make_pie()
        self.severity_view = QChartView(self.severity_pie)
        self.severity_view.setRenderHint(QPainter.Antialiasing)
        self.severity_view.setMinimumHeight(240)
        charts_row.addWidget(self.severity_view, 1)

        self.activity_chart = self._make_activity_chart()
        self.activity_view = QChartView(self.activity_chart)
        self.activity_view.setRenderHint(QPainter.Antialiasing)
        self.activity_view.setMinimumHeight(240)
        charts_row.addWidget(self.activity_view, 1)
        layout.addLayout(charts_row, 1)

        # Recent scans table
        layout.addWidget(QLabel("Recent Scans"))
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Project", "Date", "Duration", "Findings", "Score", "Status"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.table)

        self.refresh()

    def _make_pie(self) -> QChart:
        chart = QChart()
        chart.setTitle("Severity Distribution")
        chart.legend().setAlignment(Qt.AlignRight)
        chart.setBackgroundVisible(False)
        return chart

    def _make_activity_chart(self) -> QChart:
        chart = QChart()
        chart.setTitle("Recent Scan Scores")
        chart.legend().hide()
        chart.setBackgroundVisible(False)
        return chart

    # ------------------------------------------------------------------
    # Data refresh
    # ------------------------------------------------------------------

    def refresh(self) -> None:
        try:
            scans = self.ctx.db.list_scans(limit=100)
        except Exception as exc:
            self.ctx.log(f"Failed to load scans: {exc}", "ERROR")
            scans = []

        self.card_total_scans.set_value(str(len(scans)))
        total_disc = sum(s.files_discovered for s in scans)
        total_anal = sum(s.files_analyzed for s in scans)
        total_crit = sum(s.findings_critical for s in scans)
        total_high = sum(s.findings_high for s in scans)
        total_med = sum(s.findings_medium for s in scans)
        total_low = sum(s.findings_low for s in scans)
        total_info = sum(s.findings_informational for s in scans)
        self.card_files_discovered.set_value(str(total_disc))
        self.card_files_analyzed.set_value(str(total_anal))
        self.card_critical.set_value(str(total_crit))
        self.card_high.set_value(str(total_high))
        self.card_medium.set_value(str(total_med))
        self.card_low.set_value(str(total_low))
        self.card_info.set_value(str(total_info))

        # Pie chart
        self.severity_pie.removeAllSeries()
        series = QPieSeries()
        slices_data = [
            ("Critical", total_crit, "#ff0044"),
            ("High", total_high, "#ff4400"),
            ("Medium", total_med, "#ffcc00"),
            ("Low", total_low, "#00ccff"),
            ("Info", total_info, "#888888"),
        ]
        for name, val, color in slices_data:
            if val > 0:
                slice_ = series.append(f"{name} ({val})", val)
                slice_.setBrush(QColor(color))
                slice_.setLabelColor(QColor(color))
        self.severity_pie.addSeries(series)

        # Activity chart: last 10 scan scores as bar chart
        self.activity_chart.removeAllSeries()
        recent = list(reversed(scans[-10:]))
        bar_set = QBarSet("Score")
        bar_set.setColor(QColor("#00ff88"))
        for s in recent:
            bar_set.append(s.security_score)
        bar_series = QBarSeries()
        bar_series.append(bar_set)
        self.activity_chart.addSeries(bar_series)
        axis_x = QBarCategoryAxis()
        axis_x.append([s.project_name[:10] for s in recent] or ["(none)"])
        self.activity_chart.addAxis(axis_x, Qt.AlignBottom)
        bar_series.attachAxis(axis_x)
        axis_y = QValueAxis()
        axis_y.setRange(0, 100)
        axis_y.setLabelFormat("%d")
        self.activity_chart.addAxis(axis_y, Qt.AlignLeft)
        bar_series.attachAxis(axis_y)

        # Recent scans table
        self.table.setRowCount(min(len(scans), 20))
        for row, s in enumerate(scans[:20]):
            items = [
                s.project_name,
                format_timestamp(s.finished_at),
                format_duration(s.duration_seconds),
                str(s.findings_critical + s.findings_high + s.findings_medium + s.findings_low + s.findings_informational),
                f"{s.security_score}/100",
                "Completed",
            ]
            for col, txt in enumerate(items):
                item = QTableWidgetItem(txt)
                if col == 4:
                    if s.security_score >= 80:
                        item.setForeground(Qt.GlobalColor.green)
                    elif s.security_score >= 60:
                        item.setForeground(Qt.GlobalColor.yellow)
                    else:
                        item.setForeground(Qt.GlobalColor.red)
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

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
