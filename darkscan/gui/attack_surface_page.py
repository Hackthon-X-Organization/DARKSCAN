"""Attack Surface page — authorized passive external assessment.

DNS records, TLS certificate state, technology fingerprints, security-header
misconfiguration and optional certificate-transparency subdomain discovery.
Requires an explicit authorization checkbox; passive only (no port scanning,
no exploitation). Includes snapshot export and snapshot comparison for
asset change tracking.
"""

from __future__ import annotations

import json
import threading

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.scanner.attack_surface import (
    NotAuthorized,
    assess_domain,
    compare_snapshots,
    export_inventory,
)


class _SurfaceWorker(QThread):
    progress_line = Signal(str)
    finished_ok = Signal(object, object)  # findings list, inventory dict
    failed = Signal(str)

    def __init__(self, domain: str, include_ct: bool):
        super().__init__()
        self.domain = domain
        self.include_ct = include_ct
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            findings, inventory = assess_domain(
                self.domain,
                authorized=True,
                include_ct=self.include_ct,
                cancel_check=lambda: (_ := None) if not self.cancel_event.is_set() else (_ for _ in ()).throw(RuntimeError("cancelled")),
                progress=lambda m: self.progress_line.emit(m),
            )
            self.finished_ok.emit(findings, inventory)
        except NotAuthorized as exc:
            self.failed.emit(str(exc))
        except RuntimeError as exc:
            self.failed.emit(f"cancelled ({exc})")
        except Exception as exc:
            self.failed.emit(str(exc))


class AttackSurfacePage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._worker: _SurfaceWorker | None = None
        self._findings = []
        self._inventory: dict = {}

        layout = QVBoxLayout(self)
        title = QLabel("ATTACK SURFACE")
        title.setObjectName("h1")
        layout.addWidget(title)

        note = QLabel(
            "Passive-first assessment of an authorized domain: DNS records, TLS "
            "certificate state, technology fingerprints, header "
            "misconfiguration and optional certificate-transparency subdomain "
            "discovery. No port scanning, no exploitation."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        form = QFrame()
        form.setObjectName("pageCard")
        f = QHBoxLayout(form)
        f.addWidget(QLabel("Domain:"))
        self.edit_domain = QLineEdit()
        self.edit_domain.setPlaceholderText("example.com (must be owned or authorized)")
        f.addWidget(self.edit_domain, 1)
        self.chk_authorized = QCheckBox("I am authorized")
        f.addWidget(self.chk_authorized)
        self.chk_ct = QCheckBox("Include CT log discovery (network)")
        f.addWidget(self.chk_ct)
        layout.addWidget(form)

        buttons = QHBoxLayout()
        self.btn_start = QPushButton("Assess")
        self.btn_start.setObjectName("primary")
        self.btn_start.clicked.connect(self._start)
        self.btn_cancel = QPushButton("Cancel")
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(lambda: self._worker and self._worker.cancel())
        self.btn_snapshot = QPushButton("Export Snapshot…")
        self.btn_snapshot.clicked.connect(self._export_snapshot)
        self.btn_compare = QPushButton("Compare Snapshots…")
        self.btn_compare.clicked.connect(self._compare_snapshots)
        for b in (self.btn_start, self.btn_cancel, self.btn_snapshot, self.btn_compare):
            buttons.addWidget(b)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        self.status = QLabel("Idle.")
        self.status.setObjectName("muted")
        layout.addWidget(self.status)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Severity", "Rule ID", "Title", "Evidence", "Remediation"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.table, 2)

        self.inventory_view = QTextEdit()
        self.inventory_view.setReadOnly(True)
        self.inventory_view.setObjectName("mono")
        self.inventory_view.setMaximumHeight(160)
        layout.addWidget(self.inventory_view, 1)
        self.table.itemSelectionChanged.connect(self._on_select)

    def _start(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            QMessageBox.information(self, "Busy", "An assessment is already running.")
            return
        domain = self.edit_domain.text().strip()
        if not domain:
            QMessageBox.warning(self, "Missing domain", "Enter a domain name.")
            return
        if not self.chk_authorized.isChecked():
            QMessageBox.warning(
                self, "Authorization required",
                "External assessment requires explicit authorization for the "
                "target domain.")
            return
        self.status.setText("Assessing…")
        self.btn_start.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.ctx.set_status("● SURFACE", "#00ccff")
        self.ctx.log(f"Attack surface assessment started for {domain}", "INFO")
        self._worker = _SurfaceWorker(domain, self.chk_ct.isChecked())
        self._worker.progress_line.connect(lambda m: self.status.setText(m))
        self._worker.finished_ok.connect(self._on_done)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _on_done(self, findings, inventory) -> None:
        self.btn_start.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.ctx.set_status("● IDLE", "#6b7686")
        self._findings = list(findings)
        self._inventory = dict(inventory)
        self.status.setText(f"Done — {len(self._findings)} findings; "
                            f"{len(self._inventory.get('ct_subdomains', []) or [])} CT subdomains.")
        self._fill_table()
        try:
            self.inventory_view.setPlainText(json.dumps(self._inventory, indent=2, default=str)[:8000])
        except Exception:
            self.inventory_view.setPlainText("(inventory could not be rendered)")
        self.ctx.log(f"Attack surface assessment finished for {inventory.get('domain')}", "OK")
        self.ctx.db.log_event("ATTACK_SURFACE", f"Assessment of {inventory.get('domain')} finished")

    def _on_failed(self, message: str) -> None:
        self.btn_start.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.ctx.set_status("● IDLE", "#6b7686")
        self.status.setText(f"Failed: {message}")
        self.ctx.log(f"Attack surface assessment failed: {message}", "ERROR")

    def _fill_table(self) -> None:
        sev_color = {
            "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
            "low": "#00ccff", "informational": "#888888",
        }
        from PySide6.QtGui import QBrush, QColor
        self.table.setRowCount(len(self._findings))
        for row, f in enumerate(self._findings):
            cells = [f.severity.value.upper(), f.rule_id or "", f.title,
                     f.cwe or "", (f.remediation or "")[:120]]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, row)
                if col == 0:
                    item.setForeground(QBrush(QColor(sev_color.get(f.severity.value, "#888888"))))
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

    def _on_select(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        row = items[0].data(Qt.UserRole)
        if row is None or row >= len(self._findings):
            return
        f = self._findings[row]
        self.inventory_view.setPlainText(
            f"{f.title}\n\n{f.description}\n\nRemediation: {f.remediation}")

    def _export_snapshot(self) -> None:
        if not self._inventory:
            QMessageBox.information(self, "No data", "Run an assessment first.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export attack surface snapshot", "attack_surface_snapshot.json",
            "JSON (*.json)")
        if not path:
            return
        try:
            export_inventory(self._inventory, path)
            self.ctx.log(f"Snapshot exported to {path}", "OK")
        except Exception as exc:
            QMessageBox.critical(self, "Export failed", str(exc))

    def _compare_snapshots(self) -> None:
        old, _ = QFileDialog.getOpenFileName(self, "Select BASELINE snapshot", "", "JSON (*.json)")
        if not old:
            return
        new, _ = QFileDialog.getOpenFileName(self, "Select CURRENT snapshot", "", "JSON (*.json)")
        if not new:
            return
        try:
            diff = compare_snapshots(old, new)
        except Exception as exc:
            QMessageBox.critical(self, "Compare failed", str(exc))
            return
        lines = ["Asset changes:", ""]
        for key, values in diff.items():
            lines.append(f"{key}: {len(values)}")
            lines.extend(f"  - {v}" for v in values[:30])
        self.inventory_view.setPlainText("\n".join(lines))
        self.ctx.log("Snapshot comparison completed.", "OK")

    def on_show(self) -> None:
        pass
