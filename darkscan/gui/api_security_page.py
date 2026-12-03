"""API Security page — OpenAPI/Swagger/GraphQL static assessment.

Works on a project directory or a single spec file using the api_security
engine.  Optionally fetches a live OpenAPI document over HTTP (read-only)
for static review.  All checks are static/contract-level and labeled as
indicators, never proof of runtime behavior.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from PySide6.QtCore import Qt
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

from darkscan.scanner import api_security
from darkscan.utils.logger import get_logger

log = get_logger()

_SEV_COLOR = {
    "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
    "low": "#00ccff", "informational": "#888888",
}


class ApiSecurityPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._findings = []

        layout = QVBoxLayout(self)
        title = QLabel("API SECURITY")
        title.setObjectName("h1")
        layout.addWidget(title)

        note = QLabel(
            "Static analysis of OpenAPI / Swagger / GraphQL definitions: "
            "authentication definitions, TLS on documented servers, sensitive "
            "response fields, rate-limit documentation and GraphQL "
            "authorization directives. Runtime behavior is NOT verified — "
            "results are contract-level indicators."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        form = QFrame()
        form.setObjectName("pageCard")
        f = QHBoxLayout(form)
        f.addWidget(QLabel("Spec file or project directory:"))
        self.edit_path = QLineEdit()
        self.edit_path.setPlaceholderText("/path/to/openapi.json — or a directory containing specs")
        f.addWidget(self.edit_path, 1)
        self.btn_browse = QPushButton("Browse…")
        self.btn_browse.clicked.connect(self._browse)
        f.addWidget(self.btn_browse)
        self.btn_fetch = QPushButton("Fetch URL spec…")
        self.btn_fetch.setToolTip("Download an OpenAPI document over HTTP (read-only GET) for static review")
        self.btn_fetch.clicked.connect(self._fetch_url)
        f.addWidget(self.btn_fetch)
        self.btn_run = QPushButton("Analyze")
        self.btn_run.setObjectName("primary")
        self.btn_run.clicked.connect(self._run)
        f.addWidget(self.btn_run)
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

        self._show_empty()

    def _show_empty(self) -> None:
        self.table.setRowCount(0)
        self.detail.setHtml(
            "<div style='color:#6b7686'>Analyze an OpenAPI/Swagger/GraphQL "
            "definition to see security indicators here.</div>")

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select API specification", "",
            "API specs (openapi.json swagger.json *.yaml *.yml *.graphql *.gql);;All files (*)")
        if path:
            self.edit_path.setText(path)

    def _fetch_url(self) -> None:
        from PySide6.QtWidgets import QInputDialog
        url, ok = QInputDialog.getText(
            self, "Fetch API spec", "URL of the OpenAPI/Swagger document:")
        if not ok or not url.strip():
            return
        result = api_security.probe_endpoint(url.strip())
        if not result.get("ok"):
            QMessageBox.warning(self, "Fetch failed", str(result.get("error", "unknown error")))
            return
        try:
            tmp = Path(tempfile.gettempdir()) / "darkscan_fetched_spec.json"
            tmp.write_text(str(result.get("body", "")), encoding="utf-8")
            self.edit_path.setText(str(tmp))
            self.ctx.log(f"Fetched spec from {url} (headers stored for review)", "OK")
        except Exception as exc:
            QMessageBox.critical(self, "Save failed", str(exc))

    def _run(self) -> None:
        raw = self.edit_path.text().strip()
        if not raw:
            QMessageBox.warning(self, "Missing path", "Select a spec file or directory.")
            return
        path = Path(raw).expanduser()
        if not path.exists():
            QMessageBox.warning(self, "Not found", f"{raw} does not exist.")
            return
        findings = []
        if path.is_file():
            findings = api_security.analyze_spec_file(path, path.parent)
        else:
            from darkscan.scanner.file_discovery import discover_files
            from darkscan.config import Settings as _S
            files = discover_files(root=path, excluded_dirs=set(_S().excluded_dirs),
                                   excluded_extensions=set(), max_file_size_mb=5,
                                   follow_symlinks=False)
            findings = api_security.analyze(files, path, _S())
        self._findings = findings
        self._fill_table()
        self.ctx.log(f"API security analysis: {len(findings)} indicators from {raw}", "OK")
        if not findings:
            self._show_empty()

    def _fill_table(self) -> None:
        self.table.setRowCount(len(self._findings))
        for row, f in enumerate(self._findings):
            cells = [f.severity.value.upper(), f.rule_id or "", f.title,
                     f"{f.file_path}" + (f":{f.line_number}" if f.line_number else ""),
                     (f.remediation or "")[:160]]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, row)
                if col == 0:
                    item.setForeground(QBrush(QColor(_SEV_COLOR.get(f.severity.value, "#888888"))))
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

    def _on_select(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        row = items[0].data(Qt.UserRole)
        if row is None or row >= len(self._findings):
            return
        from darkscan.utils.helpers import sanitize_for_html
        esc = sanitize_for_html
        f = self._findings[row]
        self.detail.setHtml(
            f"<h2>{esc(f.title)}</h2>"
            f"<p><b>Severity:</b> {f.severity.value} · <b>Rule:</b> {esc(f.rule_id)} · "
            f"<b>CWE:</b> {esc(f.cwe)} · <b>OWASP:</b> {esc(f.owasp)}</p>"
            f"<p>{esc(f.description)}</p>"
            f"<p><b>Remediation:</b> {esc(f.remediation)}</p>")

    def on_show(self) -> None:
        pass
