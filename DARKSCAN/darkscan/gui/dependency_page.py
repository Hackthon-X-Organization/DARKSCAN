"""Dependency Analysis page."""

from __future__ import annotations

from typing import List

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.models import Finding


class DependencyPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._findings: List[Finding] = []
        self._scan_id: str | None = None

        layout = QVBoxLayout(self)
        title = QLabel("DEPENDENCY ANALYSIS")
        title.setObjectName("h1")
        layout.addWidget(title)

        sub = QLabel("Vulnerable, outdated, deprecated and unpinned dependencies found in the project manifests.")
        sub.setObjectName("muted")
        layout.addWidget(sub)

        bar = QHBoxLayout()
        self.combo_scan = QComboBox()
        self.combo_scan.currentIndexChanged.connect(self._load_scan)
        bar.addWidget(QLabel("Scan:"))
        bar.addWidget(self.combo_scan, 1)
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self._populate_scans)
        bar.addWidget(self.btn_refresh)
        layout.addLayout(bar)

        # Summary
        self.summary_label = QLabel("")
        self.summary_label.setObjectName("h2")
        layout.addWidget(self.summary_label)

        splitter = QSplitter(Qt.Horizontal)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Package", "Installed", "Vulnerable range", "Fixed", "Severity", "CVE", "Source"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_select)
        splitter.addWidget(self.table)

        detail = QFrame()
        d_layout = QVBoxLayout(detail)
        self.detail_title = QLabel("(select a dependency)")
        self.detail_title.setObjectName("h2")
        d_layout.addWidget(self.detail_title)
        self.detail_body = QTextEdit()
        self.detail_body.setReadOnly(True)
        d_layout.addWidget(self.detail_body, 1)
        splitter.addWidget(detail)
        splitter.setSizes([800, 500])
        layout.addWidget(splitter, 1)

        self._populate_scans()

    def _populate_scans(self) -> None:
        self.combo_scan.clear()
        scans = self.ctx.db.list_scans(limit=50)
        for s in scans:
            self.combo_scan.addItem(f"{s.project_name} — {s.finished_at[:19]}", s.scan_id)
        last = self.ctx.db.get_setting("ui.last_scan_id", "")
        if last:
            idx = self.combo_scan.findData(last)
            if idx >= 0:
                self.combo_scan.setCurrentIndex(idx)

    def _load_scan(self) -> None:
        scan_id = self.combo_scan.currentData()
        if not scan_id:
            return
        self._scan_id = scan_id
        self._findings = [f for f in self.ctx.db.get_findings(scan_id) if f.category == "dependency"]
        self.summary_label.setText(f"{len(self._findings)} dependency findings")
        self.table.setRowCount(len(self._findings))
        sev_colors = {"critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00", "low": "#00ccff", "informational": "#888888"}
        for row, f in enumerate(self._findings):
            cells = [
                getattr(f, "package", "") or f.title,
                getattr(f, "installed_version", ""),
                getattr(f, "vulnerable_range", "") or "—",
                getattr(f, "fixed_version", "") or "—",
                f.severity.value,
                f.cve or "—",
                getattr(f, "source", ""),
            ]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, f.fingerprint)
                if col == 4:
                    item.setForeground(QBrush(QColor(sev_colors.get(f.severity.value, "#888888"))))
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

    def _on_select(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        fp = items[0].data(Qt.UserRole)
        f = next((x for x in self._findings if x.fingerprint == fp), None)
        if not f:
            return
        sev_color = {"critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00", "low": "#00ccff", "informational": "#888888"}[f.severity.value]
        html = f"""
        <h2 style="color:{sev_color}">{f.title}</h2>
        <p><b>Package:</b> {getattr(f, 'package', '')}<br/>
           <b>Installed version:</b> {getattr(f, 'installed_version', '')}<br/>
           <b>Vulnerable range:</b> {getattr(f, 'vulnerable_range', '') or '—'}<br/>
           <b>Fixed version:</b> {getattr(f, 'fixed_version', '') or '—'}<br/>
           <b>Source:</b> {getattr(f, 'source', '')}</p>
        <p>{f.description}</p>
        <p><b>Remediation:</b> {f.remediation}</p>
        <p><b>References:</b><br/>{'<br/>'.join(f.references) if f.references else '—'}</p>
        """
        self.detail_title.setText(getattr(f, "package", "") or f.title)
        self.detail_body.setHtml(html)

    def on_show(self) -> None:
        self._populate_scans()
