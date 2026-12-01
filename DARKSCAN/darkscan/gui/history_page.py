"""Scan History page — list, search, open, compare, export, delete."""

from __future__ import annotations


from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from darkscan.utils.helpers import format_duration, format_timestamp


class HistoryPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx

        layout = QVBoxLayout(self)
        title = QLabel("SCAN HISTORY")
        title.setObjectName("h1")
        layout.addWidget(title)

        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by project name or path…")
        self.search.textChanged.connect(self._refresh)
        bar.addWidget(self.search, 1)
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self._refresh)
        bar.addWidget(self.btn_refresh)
        layout.addLayout(bar)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Project", "Path", "Finished", "Duration", "Score", "Findings", "Profile"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_select)
        layout.addWidget(self.table, 1)

        actions = QHBoxLayout()
        self.btn_open = QPushButton("Open in Results")
        self.btn_open.clicked.connect(self._open_results)
        self.btn_compare = QPushButton("Compare")
        self.btn_compare.clicked.connect(self._compare)
        self.btn_export = QPushButton("Export JSON")
        self.btn_export.clicked.connect(self._export)
        self.btn_delete = QPushButton("Delete")
        self.btn_delete.setObjectName("danger")
        self.btn_delete.clicked.connect(self._delete)
        for b in (self.btn_open, self.btn_compare, self.btn_export, self.btn_delete):
            actions.addWidget(b)
        actions.addStretch(1)
        layout.addLayout(actions)

        self._refresh()

    def _refresh(self) -> None:
        search = self.search.text().strip()
        scans = self.ctx.db.list_scans(limit=500, search=search)
        self.table.setRowCount(len(scans))
        for row, s in enumerate(scans):
            total = (s.findings_critical + s.findings_high + s.findings_medium + s.findings_low + s.findings_informational)
            cells = [s.project_name, s.project_path, format_timestamp(s.finished_at),
                     format_duration(s.duration_seconds), f"{s.security_score}/100",
                     str(total), s.profile]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, s.scan_id)
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

    def _selected_scan_id(self) -> str | None:
        items = self.table.selectedItems()
        if not items:
            return None
        return items[0].data(Qt.UserRole)

    def _on_select(self) -> None:
        pass

    def _open_results(self) -> None:
        sid = self._selected_scan_id()
        if sid:
            self.ctx.open_scan_in_results(sid)

    def _compare(self) -> None:
        sid = self._selected_scan_id()
        if sid:
            self.ctx.db.set_setting("ui.last_scan_id", sid)
            self.ctx.navigate("comparison_page")

    def _export(self) -> None:
        sid = self._selected_scan_id()
        if not sid:
            return
        from PySide6.QtWidgets import QFileDialog
        path, _ = QFileDialog.getSaveFileName(self, "Export JSON", f"darkscan_{sid}.json", "JSON (*.json)")
        if not path:
            return
        scan = self.ctx.db.get_scan(sid)
        findings = self.ctx.db.get_findings(sid)
        import json as json_mod
        payload = {
            "scan": scan.to_dict(),
            "findings": [f.to_dict() for f in findings],
        }
        with open(path, "w", encoding="utf-8") as fh:
            json_mod.dump(payload, fh, indent=2)
        self.ctx.log(f"Exported {sid} to {path}", "OK")

    def _delete(self) -> None:
        sid = self._selected_scan_id()
        if not sid:
            return
        confirm = QMessageBox.question(
            self, "Delete scan",
            "Delete this scan record and its findings?\n\nThis does NOT delete any source project files.",
            QMessageBox.Yes | QMessageBox.No,
        )
        if confirm != QMessageBox.Yes:
            return
        self.ctx.db.delete_scan(sid)
        self.ctx.log(f"Deleted scan {sid}", "WARN")
        self._refresh()

    def on_show(self) -> None:
        self._refresh()
