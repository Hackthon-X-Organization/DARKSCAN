"""Compliance workspace — framework mapping of scan findings.

Maps a scan's findings onto OWASP Top 10, OWASP ASVS, CWE Top 25, NIST SSDF,
PCI DSS, ISO/IEC 27001 and CIS Benchmark selections, showing mapped controls,
coverage and gaps.  Explicitly disclaims: automated mapping is NOT evidence
of certification or compliance.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.scanner.compliance import DISCLAIMER, frameworks, map_framework, to_dict

_SEV_COLOR = {
    "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
    "low": "#00ccff", "informational": "#888888",
}


class CompliancePage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._result = None

        layout = QVBoxLayout(self)
        title = QLabel("COMPLIANCE")
        title.setObjectName("h1")
        layout.addWidget(title)

        note = QLabel(DISCLAIMER)
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        row = QHBoxLayout()
        row.addWidget(QLabel("Scan:"))
        self.combo_scan = QComboBox()
        row.addWidget(self.combo_scan, 2)
        row.addWidget(QLabel("Framework:"))
        self.combo_framework = QComboBox()
        for fw in frameworks():
            self.combo_framework.addItem(fw["name"], fw["key"])
        row.addWidget(self.combo_framework, 1)
        self.btn_map = QPushButton("Map findings")
        self.btn_map.setObjectName("primary")
        self.btn_map.clicked.connect(self._map)
        row.addWidget(self.btn_map)
        layout.addLayout(row)

        self.summary = QLabel("")
        self.summary.setObjectName("muted")
        layout.addWidget(self.summary)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Control", "Mapped findings", "Severity mix", "Example finding"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_select)
        layout.addWidget(self.table, 2)

        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        layout.addWidget(self.detail, 1)

        self.combo_scan.currentIndexChanged.connect(lambda _i: None)
        self._refresh_scans()

    def _refresh_scans(self) -> None:
        self.combo_scan.blockSignals(True)
        self.combo_scan.clear()
        try:
            scans = self.ctx.db.list_scans(limit=50)
        except Exception:
            scans = []
        for s in scans:
            self.combo_scan.addItem(f"{s.project_name} — {s.finished_at[:19]}", s.scan_id)
        self.combo_scan.blockSignals(False)
        last = self.ctx.db.get_setting("ui.last_scan_id", "")
        if last:
            idx = self.combo_scan.findData(last)
            if idx >= 0:
                self.combo_scan.setCurrentIndex(idx)

    def _map(self) -> None:
        scan_id = self.combo_scan.currentData()
        if not scan_id:
            return
        findings = self.ctx.db.get_findings(scan_id)
        key = self.combo_framework.currentData()
        self._result = map_framework(key, findings)
        d = to_dict(self._result)
        self.summary.setText(
            f"{self._result.name}: {self._result.mapped_findings} of "
            f"{self._result.total_findings} findings map to a control; "
            f"{self._result.unmapped_findings} unmapped (shown as gaps, never hidden). "
            f"{len(self._result.controls)} distinct controls touched."
        )
        self._fill_table(d)

    def _fill_table(self, data: dict) -> None:
        controls = data.get("controls", {})
        self.table.setRowCount(len(controls))
        for row, (cid, c) in enumerate(controls.items()):
            findings = c.get("findings", [])
            sevs = sorted({f["severity"] for f in findings})
            example = findings[0]["title"] if findings else ""
            cells = [cid, str(c.get("count", 0)), ", ".join(sevs), example]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, cid)
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()
        if not controls:
            self.table.setRowCount(0)
            self.detail.setHtml(
                "<div style='color:#6b7686'>No findings mapped to this "
                "framework for the selected scan — either the scan is clean, "
                "or the detected weaknesses have no curated mapping for this "
                "framework (gaps are reported, not guessed).</div>")

    def _on_select(self) -> None:
        items = self.table.selectedItems()
        if not items or self._result is None:
            return
        cid = items[0].data(Qt.UserRole)
        control = self._result.controls.get(cid)
        if not control:
            return
        from darkscan.utils.helpers import sanitize_for_html
        esc = sanitize_for_html
        lines = [f"<h2>Control {esc(cid)}</h2>", f"<p>{self._result.mapped_findings} finding(s) mapped application-wide.</p>",
                 "<ol>"]
        for f in control.findings[:25]:
            color = _SEV_COLOR.get(f.severity.value, "#888888")
            lines.append(
                f"<li><span style='color:{color}'><b>{f.severity.value.upper()}</b></span> "
                f"{esc(f.title)} — <code>{esc(f.file_path)}:{f.line_number}</code></li>")
        lines.append("</ol>")
        if len(control.findings) > 25:
            lines.append(f"<p>… {len(control.findings) - 25} more</p>")
        self.detail.setHtml("".join(lines))

    def on_show(self) -> None:
        self._refresh_scans()
