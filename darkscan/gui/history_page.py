"""Scan History page — management dashboard, filters, bulk maintenance.

Features:
  - History dashboard (total / successful / failed / cancelled scans,
    latest scan, average duration, historical security score).
  - Filterable, sortable, searchable history table (project, path, scan ID,
    date, duration, profile, score, findings, critical, high, status).
  - Open / compare / export / delete-selected per-scan actions.
  - CLEAR ALL HISTORY with explicit confirmation, optional JSON backup,
    single database transaction, rollback on failure, and refresh of all
    dependent views.
  - Clear history older than a selected date.

Deletion NEVER touches source projects, generated reports, application
settings, logs or user-defined rules.
"""

from __future__ import annotations

import json
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox,
    QDateEdit,
    QFileDialog,
    QFrame,
    QGridLayout,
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

from PySide6.QtCore import QDate

from darkscan.gui.widgets import StatCard
from darkscan.utils.helpers import format_duration, format_timestamp

_COLUMNS = [
    "Project", "Path", "Scan ID", "Date & Time", "Duration", "Profile",
    "Score", "Findings", "Critical", "High", "Status",
]
_SEV_COLOR = {
    "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
    "low": "#00ccff", "informational": "#888888",
}


class HistoryPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx

        layout = QVBoxLayout(self)
        title = QLabel("SCAN HISTORY")
        title.setObjectName("h1")
        layout.addWidget(title)

        # --- History dashboard -------------------------------------------
        stats_grid = QGridLayout()
        stats_grid.setSpacing(8)
        self.card_total = StatCard("Total Scans")
        self.card_success = StatCard("Successful")
        self.card_failed = StatCard("Failed", value_class="Critical")
        self.card_cancelled = StatCard("Cancelled", value_class="Medium")
        self.card_avg_duration = StatCard("Avg Duration")
        self.card_avg_score = StatCard("Historical Score")
        for i, card in enumerate((self.card_total, self.card_success, self.card_failed,
                                  self.card_cancelled, self.card_avg_duration, self.card_avg_score)):
            stats_grid.addWidget(card, 0, i)
        layout.addLayout(stats_grid)

        # --- Filters ------------------------------------------------------
        filters = QFrame()
        filters.setObjectName("pageCard")
        fl = QGridLayout(filters)
        fl.setContentsMargins(10, 8, 10, 8)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by project, path or scan ID…")
        self.search.textChanged.connect(self._refresh)
        fl.addWidget(QLabel("Search:"), 0, 0)
        fl.addWidget(self.search, 0, 1, 1, 3)

        self.combo_project = QComboBox()
        self.combo_project.addItem("All projects", "")
        self.combo_project.currentIndexChanged.connect(self._refresh)
        fl.addWidget(QLabel("Project:"), 1, 0)
        fl.addWidget(self.combo_project, 1, 1)

        self.combo_profile = QComboBox()
        for label, value in (("All profiles", ""), ("Quick", "quick"),
                             ("Standard", "standard"), ("Deep", "deep")):
            self.combo_profile.addItem(label, value)
        self.combo_profile.currentIndexChanged.connect(self._refresh)
        fl.addWidget(QLabel("Profile:"), 1, 2)
        fl.addWidget(self.combo_profile, 1, 3)

        self.combo_status = QComboBox()
        for label, value in (("All statuses", ""), ("Success", "success"),
                             ("Failed", "failed"), ("Cancelled", "cancelled")):
            self.combo_status.addItem(label, value)
        self.combo_status.currentIndexChanged.connect(self._refresh)
        fl.addWidget(QLabel("Status:"), 2, 0)
        fl.addWidget(self.combo_status, 2, 1)

        self.combo_min_severity = QComboBox()
        for label, value in (("Any severity", ""), ("Has critical", "critical"),
                             ("Has high+", "high"), ("Has medium+", "medium"),
                             ("Has low+", "low"), ("Any findings", "informational")):
            self.combo_min_severity.addItem(label, value)
        self.combo_min_severity.currentIndexChanged.connect(self._refresh)
        fl.addWidget(QLabel("Severity:"), 2, 2)
        fl.addWidget(self.combo_min_severity, 2, 3)

        self.combo_score = QComboBox()
        for label, value in (("Any score", ""), ("Score ≤ 40", 40), ("Score ≤ 60", 60),
                             ("Score ≤ 80", 80), ("Score > 80", 81)):
            self.combo_score.addItem(label, value)
        self.combo_score.currentIndexChanged.connect(self._refresh)
        fl.addWidget(QLabel("Score filter:"), 3, 0)
        fl.addWidget(self.combo_score, 3, 1)

        fl.addWidget(QLabel("From:"), 3, 2)
        self.date_from = QDateEdit()
        self.date_from.setCalendarPopup(True)
        self.date_from.setSpecialValueText("any")
        self.date_from.setMinimumDate(QDate(2000, 1, 1))
        self.date_from.setDate(QDate(2000, 1, 1))
        self.date_from.dateChanged.connect(self._refresh)
        fl.addWidget(self.date_from, 3, 3)

        fl.addWidget(QLabel("To:"), 4, 0)
        self.date_to = QDateEdit()
        self.date_to.setCalendarPopup(True)
        self.date_to.setSpecialValueText("any")
        self.date_to.setMinimumDate(QDate(2000, 1, 1))
        self.date_to.setDate(QDate(2000, 1, 1))
        self.date_to.dateChanged.connect(self._refresh)
        fl.addWidget(self.date_to, 4, 1)
        layout.addWidget(filters)

        # --- History table --------------------------------------------------
        self.table = QTableWidget(0, len(_COLUMNS))
        self.table.setHorizontalHeaderLabels(_COLUMNS)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.ExtendedSelection)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSortingEnabled(True)
        layout.addWidget(self.table, 1)

        self.count_label = QLabel("")
        self.count_label.setObjectName("muted")
        layout.addWidget(self.count_label)

        # --- Actions --------------------------------------------------------
        actions = QHBoxLayout()
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self._refresh)
        self.btn_open = QPushButton("Open Results")
        self.btn_open.clicked.connect(self._open_results)
        self.btn_compare = QPushButton("Compare")
        self.btn_compare.clicked.connect(self._compare)
        self.btn_export = QPushButton("Export JSON")
        self.btn_export.clicked.connect(self._export)
        self.btn_delete_selected = QPushButton("Delete Selected Scans")
        self.btn_delete_selected.setObjectName("danger")
        self.btn_delete_selected.clicked.connect(self._delete_selected)
        self.btn_clear_older = QPushButton("Clear Older Than…")
        self.btn_clear_older.clicked.connect(self._clear_older)
        self.btn_clear_all = QPushButton("CLEAR ALL HISTORY")
        self.btn_clear_all.setObjectName("danger")
        self.btn_clear_all.setToolTip(
            "Irreversibly deletes ALL scan history records and their findings "
            "(source projects, reports, settings, logs and rules are kept).")
        self.btn_clear_all.clicked.connect(self._clear_all)
        for b in (self.btn_refresh, self.btn_open, self.btn_compare, self.btn_export,
                  self.btn_delete_selected, self.btn_clear_older, self.btn_clear_all):
            actions.addWidget(b)
        actions.addStretch(1)
        layout.addLayout(actions)

        self._refresh_projects()
        self._refresh()

    # ------------------------------------------------------------------
    # Data
    # ------------------------------------------------------------------

    def _refresh_projects(self) -> None:
        self.combo_project.blockSignals(True)
        self.combo_project.clear()
        self.combo_project.addItem("All projects", "")
        try:
            for p in self.ctx.db.list_projects():
                self.combo_project.addItem(p["project_name"], p["project_name"])
        except Exception:
            pass
        self.combo_project.blockSignals(False)

    def _date_iso(self, edit: QDateEdit) -> str:
        """ISO date bound for the DB comparison (finished_at is full ISO)."""
        d = edit.date()
        if d == QDate(2000, 1, 1):
            return ""
        # inclusive bound: end-of-day for 'to', start-of-day for 'from'
        if edit is self.date_to:
            return f"{d.toString('yyyy-MM-dd')}T23:59:59"
        return f"{d.toString('yyyy-MM-dd')}T00:00:00"

    def _refresh(self) -> None:
        self._refresh_stats()
        max_score = None
        min_score = None
        score_choice = self.combo_score.currentData()
        if score_choice == 81:
            min_score = 81
        elif isinstance(score_choice, int):
            max_score = score_choice
        try:
            scans = self.ctx.db.list_scans_filtered(
                search=self.search.text().strip(),
                project=self.combo_project.currentData() or "",
                profile=self.combo_profile.currentData() or "",
                status=self.combo_status.currentData() or "",
                date_from=self._date_iso(self.date_from),
                date_to=self._date_iso(self.date_to),
                min_score=min_score,
                max_score=max_score,
                min_severity=self.combo_min_severity.currentData() or "",
                limit=1000,
            )
        except Exception as exc:
            self.ctx.log(f"History query failed: {exc}", "ERROR")
            scans = []

        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(scans))
        for row, s in enumerate(scans):
            total = (s.findings_critical + s.findings_high + s.findings_medium
                     + s.findings_low + s.findings_informational)
            cells = [
                s.project_name, s.project_path, s.scan_id[:12] + "…",
                format_timestamp(s.finished_at), format_duration(s.duration_seconds),
                s.profile, str(s.security_score) if s.status == "success" else "—",
                str(total) if s.status == "success" else "—",
                str(s.findings_critical), str(s.findings_high), s.status,
            ]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, s.scan_id)
                if col in (6, 7, 8, 9) and s.status == "success":
                    try:
                        value = int(txt)
                    except ValueError:
                        value = 0
                    if col in (6,):
                        color = ("#00ff88" if self.ctx.theme.is_dark() else "#00995c") if value >= 80 else \
                                ("#ffcc00" if value >= 60 else "#ff0044")
                        item.setForeground(QBrush(QColor(color)))
                    if col in (8,) and value > 0:
                        item.setForeground(QBrush(QColor(_SEV_COLOR["critical"])))
                    if col in (9,) and value > 0:
                        item.setForeground(QBrush(QColor(_SEV_COLOR["high"])))
                if col == 10 and s.status != "success":
                    item.setForeground(QBrush(QColor("#ff0044")))
                self.table.setItem(row, col, item)
        self.table.setSortingEnabled(True)
        self.count_label.setText(f"{len(scans)} scan(s) shown (most recent first; click headers to sort).")

    def _refresh_stats(self) -> None:
        try:
            stats = self.ctx.db.scan_history_stats()
        except Exception as exc:
            self.ctx.log(f"History stats failed: {exc}", "ERROR")
            return
        self.card_total.set_value(str(stats["total_scans"]))
        self.card_success.set_value(str(stats["successful"]))
        self.card_failed.set_value(str(stats["failed"]))
        self.card_cancelled.set_value(str(stats["cancelled"]))
        avg = stats.get("avg_duration_seconds")
        self.card_avg_duration.set_value(format_duration(avg) if avg is not None else "—")
        avg_score = stats.get("avg_security_score")
        self.card_avg_score.set_value(f"{avg_score:.0f}/100" if avg_score is not None else "—")

    # ------------------------------------------------------------------
    # Row actions
    # ------------------------------------------------------------------

    def _selected_ids(self) -> list[str]:
        rows = {index.row() for index in self.table.selectionModel().selectedRows()} \
            if self.table.selectionModel() else set()
        if not rows:
            items = self.table.selectedItems()
            rows = {i.row() for i in items} if items else set()
        ids = []
        for row in sorted(rows):
            item = self.table.item(row, 0)
            if item is not None:
                ids.append(item.data(Qt.UserRole))
        return ids

    def _open_results(self) -> None:
        ids = self._selected_ids()
        if ids:
            self.ctx.open_scan_in_results(ids[0])

    def _compare(self) -> None:
        ids = self._selected_ids()
        if ids:
            self.ctx.db.set_setting("ui.last_scan_id", ids[0])
            self.ctx.navigate("comparison_page")

    def _export(self) -> None:
        ids = self._selected_ids()
        if not ids:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export scan backup", f"darkscan_{ids[0][:8]}.json", "JSON (*.json)")
        if not path:
            return
        try:
            payload = {"scans": [], "findings": []}
            for sid in ids:
                scan = self.ctx.db.get_scan(sid)
                if scan:
                    payload["scans"].append(scan.to_dict())
                    payload["findings"].extend(f.to_dict() for f in self.ctx.db.get_findings(sid))
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            self.ctx.log(f"Exported {len(ids)} scan(s) to {path}", "OK")
        except Exception as exc:
            QMessageBox.critical(self, "Export failed", str(exc))

    def _delete_selected(self) -> None:
        ids = self._selected_ids()
        if not ids:
            QMessageBox.information(self, "Nothing selected", "Select one or more scans first.")
            return
        confirm = QMessageBox.question(
            self, "Delete selected scans",
            f"Delete {len(ids)} scan record(s) with all their findings?\n\n"
            "This does NOT delete source project files or generated reports.",
            QMessageBox.Yes | QMessageBox.No)
        if confirm != QMessageBox.Yes:
            return
        try:
            deleted = self.ctx.db.delete_scans(ids)
        except Exception as exc:
            QMessageBox.critical(self, "Delete failed",
                                 f"The database rolled back to its previous state.\n\n{exc}")
            return
        self.ctx.log(f"Deleted {deleted} scan(s).", "WARN")
        self.ctx.db.log_event("HISTORY", f"Deleted {deleted} scan(s) manually")
        self._after_history_change()

    # ------------------------------------------------------------------
    # CLEAR ALL HISTORY
    # ------------------------------------------------------------------

    def _offer_backup(self, count: int) -> bool:
        """Returns True when the user accepted a backup and it succeeded, or
        chose to skip it. Returns False when the operation should abort."""
        answer = QMessageBox.question(
            self, "Optional backup",
            f"{count} scan record(s) will be deleted.\n\n"
            "Export a JSON backup of the full history first?",
            QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel)
        if answer == QMessageBox.Cancel:
            return False
        if answer == QMessageBox.Yes:
            default_name = f"darkscan_history_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            path, _ = QFileDialog.getSaveFileName(self, "Backup history", default_name, "JSON (*.json)")
            if not path:
                return False
            try:
                payload = {"scans": [], "findings": []}
                for scan in self.ctx.db.list_scans(limit=100000):
                    payload["scans"].append(scan.to_dict())
                    payload["findings"].extend(
                        f.to_dict() for f in self.ctx.db.get_findings(scan.scan_id))
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, indent=2)
                self.ctx.log(f"History backup written to {path}", "OK")
            except Exception as exc:
                QMessageBox.critical(self, "Backup failed", str(exc))
                return False
        return True

    def _clear_all(self) -> None:
        try:
            stats = self.ctx.db.scan_history_stats()
            count = stats["total_scans"]
        except Exception as exc:
            QMessageBox.critical(self, "Database error", str(exc))
            return
        if count == 0:
            QMessageBox.information(self, "History empty", "There is no scan history to delete.")
            return

        # 1. Explicit, informative confirmation
        confirm = QMessageBox.warning(
            self, "CLEAR ALL HISTORY",
            f"This will IRREVERSIBLY delete ALL {count} scan record(s) and "
            "every stored finding and triage decision.\n\n"
            "What IS deleted:  scan records, findings, triage decisions.\n"
            "What is KEPT:  source projects, generated reports, application "
            "settings, logs, user-defined rules.\n\n"
            "Proceed?",
            QMessageBox.Yes | QMessageBox.No)
        if confirm != QMessageBox.Yes:
            return

        # 2. Optional backup
        if not self._offer_backup(count):
            return

        # 3. Transactional deletion with rollback
        try:
            result = self.ctx.db.clear_all_history()
        except Exception as exc:
            QMessageBox.critical(
                self, "Deletion failed",
                "The database transaction rolled back — your history is "
                f"unchanged.\n\n{exc}")
            self.ctx.log("CLEAR ALL HISTORY failed and rolled back.", "ERROR")
            return

        # 4. Refresh everything that depends on history
        self.ctx.log(
            f"Cleared ALL history: {result['scans']} scans, "
            f"{result['findings']} findings, {result['decisions']} triage decisions.",
            "WARN")
        self.ctx.db.log_event(
            "HISTORY",
            f"Cleared all history ({result['scans']} scans, {result['findings']} findings)")
        self._after_history_change()

    def _clear_older(self) -> None:
        dlg = QDateEdit()
        dlg.setCalendarPopup(True)
        dlg.setDate(QDate.currentDate().addMonths(-6))
        box = QMessageBox(self)
        box.setWindowTitle("Clear history older than…")
        box.setText("Delete all scans finished BEFORE the selected date.\n"
                    "Source projects, reports, settings, logs and rules are kept.")
        box.addButton(QMessageBox.Cancel)
        ok_btn = box.addButton("Delete", QMessageBox.AcceptRole)
        lay = box.layout()
        dlg.setObjectName("olderThan")
        lay.addWidget(dlg, lay.rowCount(), 0, 1, lay.columnCount())
        box.exec()
        if box.clickedButton() is not ok_btn:
            return
        cutoff_date = dlg.date()
        cutoff_iso = f"{cutoff_date.toString('yyyy-MM-dd')}T00:00:00"
        try:
            stats = self.ctx.db.scan_history_stats()
        except Exception:
            stats = {"total_scans": 0}
        if stats["total_scans"] == 0:
            QMessageBox.information(self, "History empty", "There is no scan history to delete.")
            return
        if not self._offer_backup(stats["total_scans"]):
            return
        try:
            result = self.ctx.db.delete_scans_older_than(cutoff_iso)
        except Exception as exc:
            QMessageBox.critical(
                self, "Deletion failed",
                "The database transaction rolled back — your history is "
                f"unchanged.\n\n{exc}")
            return
        if result["scans"] == 0:
            QMessageBox.information(self, "Nothing deleted",
                                    "No scans finished before that date.")
            return
        self.ctx.log(f"Cleared {result['scans']} scan(s) older than "
                     f"{cutoff_date.toString('yyyy-MM-dd')}.", "WARN")
        self.ctx.db.log_event("HISTORY",
                              f"Cleared {result['scans']} scans older than {cutoff_iso[:10]}")
        self._after_history_change()

    def _after_history_change(self) -> None:
        """Refresh history page + dashboard + comparison views consistently."""
        self._refresh_projects()
        self._refresh()
        try:
            dashboard = self.ctx.main_window.pages.get("dashboard")
            if dashboard and hasattr(dashboard, "refresh"):
                dashboard.refresh()
        except Exception as exc:
            self.ctx.log(f"Dashboard refresh failed: {exc}", "WARN")
        try:
            comparison = self.ctx.main_window.pages.get("comparison_page")
            if comparison and hasattr(comparison, "on_show"):
                comparison.on_show()
        except Exception as exc:
            self.ctx.log(f"Comparison refresh failed: {exc}", "WARN")
        try:
            results = self.ctx.main_window.pages.get("results_page")
            if results and hasattr(results, "on_show") and self.ctx.main_window.pages.get(
                    "results_page")._scan_id:
                results.on_show()
        except Exception:
            pass

    def on_show(self) -> None:
        self._refresh_projects()
        self._refresh()
