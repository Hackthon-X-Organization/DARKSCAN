"""Container Security page — static container analysis + optional Trivy/Syft.

The static checks cover Dockerfiles and docker-compose files (additive to
the VULN-DOCKER-* rules that already run in deep code scans).  Image
scanning via Trivy and SBOM generation via Syft are OPTIONAL integrations
that degrade gracefully when the binaries are missing.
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

from PySide6.QtCore import QThread

from darkscan.scanner import container_security
from darkscan.scanner.file_discovery import discover_files
from darkscan.config import Settings as _DefaultSettings
from darkscan.utils.logger import get_logger

log = get_logger()

_SEV_COLOR = {
    "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
    "low": "#00ccff", "informational": "#888888", "unknown": "#888888",
}


class _StaticWorker(QThread):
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
            findings = container_security.analyze(files, self.project, _DefaultSettings())
            self.finished_ok.emit(findings)
        except Exception as exc:
            log.exception("container static analysis failed")
            self.failed.emit(str(exc))


class _TrivyWorker(QThread):
    finished_ok = Signal(dict)
    failed = Signal(str)

    def __init__(self, image: str):
        super().__init__()
        self.image = image

    def run(self) -> None:
        try:
            result = container_security.trivy_image_scan(self.image)
            self.finished_ok.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class _SyftWorker(QThread):
    finished_ok = Signal(dict)
    failed = Signal(str)

    def __init__(self, image: str):
        super().__init__()
        self.image = image

    def run(self) -> None:
        try:
            result = container_security.syft_sbom(self.image)
            self.finished_ok.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class ContainerSecurityPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._worker: QThread | None = None
        self._rows = []

        layout = QVBoxLayout(self)
        title = QLabel("CONTAINER SECURITY")
        title.setObjectName("h1")
        layout.addWidget(title)

        note = QLabel(
            "Static analysis of Dockerfiles and docker-compose files (privileged "
            "containers, host namespaces, docker.sock mounts, unpinned images, "
            "baked-in credentials, pipe-to-shell builds). Optional image "
            "scanning with Trivy and SBOM export with Syft when installed — "
            "clearly marked unavailable otherwise."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        form = QFrame()
        form.setObjectName("pageCard")
        f = QVBoxLayout(form)
        r1 = QHBoxLayout()
        r1.addWidget(QLabel("Project path:"))
        self.edit_project = QLineEdit()
        self.edit_project.setPlaceholderText("Directory containing Dockerfile / docker-compose.yml")
        r1.addWidget(self.edit_project, 1)
        self.btn_browse = QPushButton("Browse…")
        self.btn_browse.clicked.connect(self._browse_project)
        r1.addWidget(self.btn_browse)
        self.btn_static = QPushButton("Analyze files")
        self.btn_static.setObjectName("primary")
        self.btn_static.clicked.connect(self._run_static)
        r1.addWidget(self.btn_static)
        f.addLayout(r1)

        r2 = QHBoxLayout()
        r2.addWidget(QLabel("Image (name:tag):"))
        self.edit_image = QLineEdit()
        self.edit_image.setPlaceholderText("e.g. myapp:1.4.2 — scanned by Trivy (optional tool)")
        r2.addWidget(self.edit_image, 1)
        self.btn_trivy = QPushButton("Trivy scan")
        self.btn_trivy.clicked.connect(self._run_trivy)
        r2.addWidget(self.btn_trivy)
        self.btn_syft = QPushButton("Syft SBOM")
        self.btn_syft.clicked.connect(self._run_syft)
        r2.addWidget(self.btn_syft)
        f.addLayout(r2)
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

    def _browse_project(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select project directory")
        if path:
            self.edit_project.setText(path)

    def _fill_table(self) -> None:
        self.table.setRowCount(len(self._rows))
        for row, entry in enumerate(self._rows):
            cells = [
                str(entry.get("severity", "unknown")).upper(),
                str(entry.get("rule_id", entry.get("package", ""))),
                str(entry.get("title", "")),
                str(entry.get("location", entry.get("target", ""))),
                (str(entry.get("remediation", "")) or
                 (f"Installed: {entry.get('installed_version','')} → Fixed: {entry.get('fixed_version','')}"
                  if entry.get("package") else ""))[:160],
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
        entry = self._rows[row]
        self.detail.setPlainText(json.dumps(entry, indent=2, default=str)[:4000])

    # ----- static -------------------------------------------------------

    def _run_static(self) -> None:
        raw = self.edit_project.text().strip()
        if not raw:
            QMessageBox.warning(self, "Missing path", "Select a project directory.")
            return
        path = Path(raw).expanduser()
        if not path.is_dir():
            QMessageBox.warning(self, "Not found", f"{raw} is not a directory.")
            return
        self.btn_static.setEnabled(False)
        self.ctx.log(f"Container static analysis started for {raw}", "INFO")
        self._worker = _StaticWorker(path)
        self._worker.finished_ok.connect(self._static_done)
        self._worker.failed.connect(self._failed)
        self._worker.start()

    def _static_done(self, findings) -> None:
        self.btn_static.setEnabled(True)
        self._rows = [{
            "severity": f.severity.value, "rule_id": f.rule_id,
            "title": f.title, "location": f"{f.file_path}:{f.line_number}",
            "remediation": f.remediation, "description": f.description,
            "scanner": f.scanner,
        } for f in findings]
        self._fill_table()
        self.ctx.log(f"Container static analysis finished: {len(self._rows)} findings.", "OK")

    # ----- trivy / syft --------------------------------------------------

    def _run_trivy(self) -> None:
        image = self.edit_image.text().strip()
        if not image:
            QMessageBox.warning(self, "Missing image", "Enter an image name.")
            return
        self.btn_trivy.setEnabled(False)
        self.ctx.log(f"Trivy scan started for {image} (optional tool)", "INFO")
        self._worker = _TrivyWorker(image)
        self._worker.finished_ok.connect(self._trivy_done)
        self._worker.failed.connect(self._failed)
        self._worker.start()

    def _trivy_done(self, result: dict) -> None:
        self.btn_trivy.setEnabled(True)
        if not result.get("available"):
            QMessageBox.warning(self, "Trivy unavailable", result.get("reason", ""))
            self.ctx.log("Trivy is not installed — integration unavailable.", "WARN")
            return
        if result.get("status") == "error":
            QMessageBox.warning(self, "Trivy failed", result.get("reason", ""))
            return
        self._rows = [{
            "severity": v.get("severity", "unknown"), "rule_id": "TRIVY",
            "title": v.get("title", ""), "location": v.get("target", ""),
            "remediation": f"Upgrade {v.get('package','')} to {v.get('fixed_version','') or 'a fixed version'}",
            "description": v.get("description", ""), "scanner": "trivy",
        } for v in result.get("findings", [])]
        self._fill_table()
        self.ctx.log(f"Trivy finished: {len(self._rows)} vulnerabilities.", "OK")

    def _run_syft(self) -> None:
        image = self.edit_image.text().strip()
        if not image:
            QMessageBox.warning(self, "Missing image", "Enter an image name.")
            return
        self.btn_syft.setEnabled(False)
        self._worker = _SyftWorker(image)
        self._worker.finished_ok.connect(self._syft_done)
        self._worker.failed.connect(self._failed)
        self._worker.start()

    def _syft_done(self, result: dict) -> None:
        self.btn_syft.setEnabled(True)
        if not result.get("available"):
            QMessageBox.warning(self, "Syft unavailable", result.get("reason", ""))
            self.ctx.log("Syft is not installed — integration unavailable.", "WARN")
            return
        if result.get("status") == "error":
            QMessageBox.warning(self, "Syft failed", result.get("reason", ""))
            return
        self._rows = [{
            "severity": "informational", "rule_id": "SYFT-SBOM",
            "title": f"{p.get('name','')}@{p.get('version','')}",
            "location": p.get("type", ""), "remediation": "",
            "description": "SBOM package (from Syft)", "scanner": "syft",
        } for p in result.get("packages", [])[:500]]
        self._fill_table()
        self.ctx.log(f"Syft SBOM: {len(self._rows)} packages.", "OK")

    def _failed(self, message: str) -> None:
        self.btn_static.setEnabled(True)
        self.btn_trivy.setEnabled(True)
        self.btn_syft.setEnabled(True)
        QMessageBox.critical(self, "Operation failed", message)
        self.ctx.log(f"Container security operation failed: {message}", "ERROR")

    def on_show(self) -> None:
        pass
