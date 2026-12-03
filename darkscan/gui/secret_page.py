"""Secret Scanner page — list of detected secrets (masked), filter, mark false positives."""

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
from PySide6.QtWidgets import QMessageBox

from darkscan.models import Finding, FindingStatus


class SecretPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._findings: List[Finding] = []
        self._scan_id: str | None = None

        layout = QVBoxLayout(self)
        title = QLabel("SECRET SCANNER")
        title.setObjectName("h1")
        layout.addWidget(title)

        warning = QLabel("All secret values are masked. DARKSCAN never stores or displays raw credentials.")
        warning.setStyleSheet("color:#ffcc00;padding:6px;border:1px solid #ffcc00;border-radius:3px;")
        layout.addWidget(warning)

        bar = QHBoxLayout()
        self.combo_scan = QComboBox()
        self.combo_scan.currentIndexChanged.connect(self._load_scan)
        bar.addWidget(QLabel("Scan:"))
        bar.addWidget(self.combo_scan, 1)
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self._populate_scans)
        bar.addWidget(self.btn_refresh)
        layout.addLayout(bar)

        self.summary_label = QLabel("")
        self.summary_label.setObjectName("h2")
        layout.addWidget(self.summary_label)

        splitter = QSplitter(Qt.Horizontal)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Type", "Masked value", "File", "Line", "Severity", "Confidence", "Status"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_select)
        splitter.addWidget(self.table)

        detail = QFrame()
        d_layout = QVBoxLayout(detail)
        self.detail_title = QLabel("(select a secret)")
        self.detail_title.setObjectName("h2")
        d_layout.addWidget(self.detail_title)
        self.detail_body = QTextEdit()
        self.detail_body.setReadOnly(True)
        d_layout.addWidget(self.detail_body, 1)

        actions = QHBoxLayout()
        self.btn_fp = QPushButton("Mark False Positive")
        self.btn_fp.clicked.connect(lambda: self._set_status(FindingStatus.FALSE_POSITIVE))
        self.btn_accept = QPushButton("Mark Accepted Risk")
        self.btn_accept.clicked.connect(lambda: self._set_status(FindingStatus.ACCEPTED_RISK))
        self.btn_reopen = QPushButton("Reopen")
        self.btn_reopen.clicked.connect(lambda: self._set_status(FindingStatus.OPEN))
        for b in (self.btn_fp, self.btn_accept, self.btn_reopen):
            actions.addWidget(b)
        actions.addStretch(1)
        d_layout.addLayout(actions)
        splitter.addWidget(detail)
        splitter.setSizes([800, 500])
        layout.addWidget(splitter, 1)

        self._populate_scans()

    def _populate_scans(self) -> None:
        self.combo_scan.clear()
        for s in self.ctx.db.list_scans(limit=50):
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
        self._findings = [f for f in self.ctx.db.get_findings(scan_id) if f.category == "secret"]
        self.summary_label.setText(f"{len(self._findings)} secret findings (all masked)")
        self.table.setRowCount(len(self._findings))
        sev_colors = {"critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00", "low": "#00ccff", "informational": "#888888"}
        for row, f in enumerate(self._findings):
            cells = [
                getattr(f, "secret_type", "") or f.scanner,
                getattr(f, "masked_value", "") or "(masked)",
                f.file_path,
                str(f.line_number),
                f.severity.value,
                f.confidence.value,
                f.status.value,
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
        <p><b>Masked value:</b> <code style="color:#00ccff">{getattr(f, 'masked_value', '')}</code><br/>
           <b>Secret type:</b> {getattr(f, 'secret_type', '')}<br/>
           <b>Location:</b> <code>{f.file_path}:{f.line_number}</code><br/>
           <b>Scanner:</b> {f.scanner}</p>
        <p>{f.description}</p>
        <p><b>Remediation:</b> {f.remediation}</p>
        <p><b>Status:</b> {f.status.value}</p>
        """
        self.detail_title.setText(f.title)
        self.detail_body.setHtml(html)

    def _set_status(self, status: FindingStatus) -> None:
        items = self.table.selectedItems()
        if not items or not self._scan_id:
            return
        fp = items[0].data(Qt.UserRole)
        try:
            self.ctx.db.update_finding_status(self._scan_id, fp, status)
            for f in self._findings:
                if f.fingerprint == fp:
                    f.status = status
                    break
            self._load_scan()
            self.ctx.log(f"Secret marked as {status.value}", "OK")
        except Exception as exc:
            QMessageBox.critical(self, "Error", str(exc))

    def on_show(self) -> None:
        self._populate_scans()
