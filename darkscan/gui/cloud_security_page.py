"""Cloud Security page — IaC static analysis + optional Checkov/Kubescape.

Analyzes Terraform, Kubernetes manifests and CloudFormation templates with
DARKSCAN's built-in checks; Checkov / Kubescape / Prowler are OPTIONAL
integrations that degrade gracefully when not installed.
"""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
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

from darkscan.config import Settings as _DefaultSettings
from darkscan.scanner import iac_security
from darkscan.scanner.file_discovery import discover_files
from darkscan.utils.logger import get_logger

log = get_logger()

_SEV_COLOR = {
    "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
    "low": "#00ccff", "informational": "#888888", "unknown": "#888888",
}


class _IacWorker(QThread):
    finished_ok = Signal(list)
    failed = Signal(str)

    def __init__(self, project: Path):
        super().__init__()
        self.project = project

    def run(self) -> None:
        try:
            files = discover_files(root=self.project,
                                   excluded_dirs=set(_DefaultSettings().excluded_dirs),
                                   excluded_extensions=set(),
                                   max_file_size_mb=5, follow_symlinks=False)
            findings = iac_security.analyze(files, self.project, _DefaultSettings())
            self.finished_ok.emit(findings)
        except Exception as exc:
            log.exception("IaC analysis failed")
            self.failed.emit(str(exc))


class _CheckovWorker(QThread):
    finished_ok = Signal(dict)
    failed = Signal(str)

    def __init__(self, path: str):
        super().__init__()
        self.path = path

    def run(self) -> None:
        try:
            self.finished_ok.emit(iac_security.checkov_scan(self.path))
        except Exception as exc:
            self.failed.emit(str(exc))


class _KubescapeWorker(QThread):
    finished_ok = Signal(dict)
    failed = Signal(str)

    def __init__(self, path: str):
        super().__init__()
        self.path = path

    def run(self) -> None:
        try:
            self.finished_ok.emit(iac_security.kubescape_scan(self.path))
        except Exception as exc:
            self.failed.emit(str(exc))


class CloudSecurityPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._worker: QThread | None = None
        self._rows = []

        layout = QVBoxLayout(self)
        title = QLabel("CLOUD SECURITY (IaC)")
        title.setObjectName("h1")
        layout.addWidget(title)

        note = QLabel(
            "Static analysis of Terraform, Kubernetes manifests and "
            "CloudFormation: open security groups, public buckets, wildcard "
            "IAM, unencrypted storage, IMDSv1, hardcoded provider keys, "
            "privileged containers, host namespaces. Checkov / Kubescape run "
            "when installed (optional integrations)."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        form = QFrame()
        form.setObjectName("pageCard")
        f = QHBoxLayout(form)
        f.addWidget(QLabel("IaC directory:"))
        self.edit_path = QLineEdit()
        self.edit_path.setPlaceholderText("Directory with .tf / k8s manifests / CloudFormation")
        f.addWidget(self.edit_path, 1)
        self.btn_browse = QPushButton("Browse…")
        self.btn_browse.clicked.connect(self._browse)
        f.addWidget(self.btn_browse)
        self.btn_run = QPushButton("Analyze")
        self.btn_run.setObjectName("primary")
        self.btn_run.clicked.connect(self._run)
        f.addWidget(self.btn_run)
        self.btn_checkov = QPushButton("Checkov")
        self.btn_checkov.clicked.connect(self._run_checkov)
        f.addWidget(self.btn_checkov)
        self.btn_kubescape = QPushButton("Kubescape")
        self.btn_kubescape.clicked.connect(self._run_kubescape)
        f.addWidget(self.btn_kubescape)
        layout.addWidget(form)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Severity", "Rule ID", "Title", "Location", "Remediation"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_select)
        layout.addWidget(self.table, 2)

        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        layout.addWidget(self.detail, 1)

    def _browse(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select IaC directory")
        if path:
            self.edit_path.setText(path)

    def _run(self) -> None:
        raw = self.edit_path.text().strip()
        if not raw:
            QMessageBox.warning(self, "Missing path", "Select an IaC directory.")
            return
        path = Path(raw).expanduser()
        if not path.is_dir():
            QMessageBox.warning(self, "Not found", f"{raw} is not a directory.")
            return
        self.btn_run.setEnabled(False)
        self.ctx.log(f"IaC analysis started for {raw}", "INFO")
        self._worker = _IacWorker(path)
        self._worker.finished_ok.connect(self._run_done)
        self._worker.failed.connect(self._failed)
        self._worker.start()

    def _run_done(self, findings) -> None:
        self.btn_run.setEnabled(True)
        self._rows = [{
            "severity": f.severity.value, "rule_id": f.rule_id,
            "title": f.title, "location": f"{f.file_path}:{f.line_number}",
            "remediation": f.remediation, "description": f.description,
            "scanner": f.scanner,
        } for f in findings]
        self._fill_table()
        self.ctx.log(f"IaC analysis finished: {len(self._rows)} findings.", "OK")

    def _run_checkov(self) -> None:
        raw = self.edit_path.text().strip()
        if not raw:
            QMessageBox.warning(self, "Missing path", "Select an IaC directory.")
            return
        self.btn_checkov.setEnabled(False)
        self._worker = _CheckovWorker(raw)
        self._worker.finished_ok.connect(self._tool_done)
        self._worker.failed.connect(self._failed)
        self._worker.start()

    def _run_kubescape(self) -> None:
        raw = self.edit_path.text().strip()
        if not raw:
            QMessageBox.warning(self, "Missing path", "Select an IaC directory.")
            return
        self.btn_kubescape.setEnabled(False)
        self._worker = _KubescapeWorker(raw)
        self._worker.finished_ok.connect(self._tool_done)
        self._worker.failed.connect(self._failed)
        self._worker.start()

    def _tool_done(self, result: dict) -> None:
        self.btn_checkov.setEnabled(True)
        self.btn_kubescape.setEnabled(True)
        name = result.get("scanner", "tool")
        if not result.get("available"):
            QMessageBox.warning(self, f"{name} unavailable", result.get("reason", ""))
            self.ctx.log(f"{name} is not installed — integration unavailable.", "WARN")
            return
        if result.get("status") == "error":
            QMessageBox.warning(self, f"{name} failed", result.get("reason", ""))
            return
        self._rows = [{
            "severity": v.get("severity", "medium"), "rule_id": name.upper(),
            "title": v.get("title", ""), "location": v.get("file_path", v.get("resource", "")),
            "remediation": "", "description": v.get("description", ""),
            "scanner": name,
        } for v in result.get("findings", [])]
        self._fill_table()
        self.ctx.log(f"{name} finished: {len(self._rows)} findings.", "OK")

    def _fill_table(self) -> None:
        self.table.setRowCount(len(self._rows))
        for row, entry in enumerate(self._rows):
            cells = [
                str(entry.get("severity", "unknown")).upper(),
                str(entry.get("rule_id", "")),
                str(entry.get("title", "")),
                str(entry.get("location", "")),
                (str(entry.get("remediation", "")) or str(entry.get("description", "")))[:160],
            ]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, row)
                if col == 0:
                    item.setForeground(QBrush(QColor(_SEV_COLOR.get(str(entry.get("severity", "")).lower(), "#888888"))))
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

    def _on_select(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        row = items[0].data(Qt.UserRole)
        if row is None or row >= len(self._rows):
            return
        self.detail.setPlainText(json.dumps(self._rows[row], indent=2, default=str)[:4000])

    def _failed(self, message: str) -> None:
        self.btn_run.setEnabled(True)
        self.btn_checkov.setEnabled(True)
        self.btn_kubescape.setEnabled(True)
        QMessageBox.critical(self, "Operation failed", message)
        self.ctx.log(f"Cloud security operation failed: {message}", "ERROR")

    def on_show(self) -> None:
        pass
