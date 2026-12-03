"""Security Reports page — generate PDF/HTML/JSON/SARIF reports for any scan."""

from __future__ import annotations

import json as json_mod
from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from darkscan.config import DEFAULT_REPORT_DIR
from darkscan.reports import html_report, json_report, pdf_report, sarif_report
from darkscan.utils.helpers import sanitize_filename


class ReportsPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx

        layout = QVBoxLayout(self)
        title = QLabel("SECURITY REPORTS")
        title.setObjectName("h1")
        layout.addWidget(title)

        sub = QLabel("Generate branded PDF, standalone HTML, machine-readable JSON, or SARIF 2.1.0 reports for any past scan.")
        sub.setObjectName("muted")
        layout.addWidget(sub)

        # Form
        form = QFormLayout()
        self.combo_scan = QComboBox()
        form.addRow("Scan:", self.combo_scan)
        self.edit_outdir = QLineEdit(str(DEFAULT_REPORT_DIR))
        btn_browse = QPushButton("Browse…")
        btn_browse.clicked.connect(self._browse_dir)
        row_outdir = QHBoxLayout()
        row_outdir.addWidget(self.edit_outdir)
        row_outdir.addWidget(btn_browse)
        form.addRow("Output dir:", row_outdir)
        self.chk_pdf = QCheckBox("PDF (branded)")
        self.chk_pdf.setChecked(True)
        self.chk_html = QCheckBox("HTML")
        self.chk_html.setChecked(True)
        self.chk_json = QCheckBox("JSON")
        self.chk_json.setChecked(True)
        self.chk_sarif = QCheckBox("SARIF 2.1.0")
        self.chk_sarif.setChecked(True)
        form.addRow("Formats:", self._row(self.chk_pdf, self.chk_html, self.chk_json, self.chk_sarif))
        layout.addLayout(form)

        # Generate button
        btn_row = QHBoxLayout()
        self.btn_generate = QPushButton("Generate Report(s)")
        self.btn_generate.setObjectName("primary")
        self.btn_generate.clicked.connect(self._generate)
        btn_row.addWidget(self.btn_generate)
        btn_row.addStretch(1)
        layout.addLayout(btn_row)

        # Output
        layout.addWidget(QLabel("Output"))
        self.output_label = QLabel("(no reports generated yet)")
        self.output_label.setObjectName("mono")
        self.output_label.setWordWrap(True)
        layout.addWidget(self.output_label)

        self._populate()

    def _row(self, *widgets) -> QWidget:
        w = QWidget()
        h = QHBoxLayout(w)
        h.setContentsMargins(0, 0, 0, 0)
        for x in widgets:
            h.addWidget(x)
        h.addStretch(1)
        return w

    def _browse_dir(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Output directory")
        if path:
            self.edit_outdir.setText(path)

    def _populate(self) -> None:
        self.combo_scan.clear()
        for s in self.ctx.db.list_scans(limit=100):
            self.combo_scan.addItem(f"{s.project_name} — {s.finished_at[:19]}", s.scan_id)
        last = self.ctx.db.get_setting("ui.last_scan_id", "")
        if last:
            idx = self.combo_scan.findData(last)
            if idx >= 0:
                self.combo_scan.setCurrentIndex(idx)

    def _generate(self) -> None:
        scan_id = self.combo_scan.currentData()
        if not scan_id:
            QMessageBox.warning(self, "No scan", "Pick a scan first.")
            return
        scan = self.ctx.db.get_scan(scan_id)
        if not scan:
            return
        findings = self.ctx.db.get_findings(scan_id)
        # Scanner statuses: we don't persist them in a separate table, so reconstruct
        # from the comma-separated scanners_used/scanners_unavailable columns.
        statuses = {}
        for name in (scan.scanners_used or "").split(","):
            name = name.strip()
            if name:
                statuses[name] = "ok"
        for name in (scan.scanners_unavailable or "").split(","):
            name = name.strip()
            if name:
                statuses[name] = "unavailable" if name == "disabled" else "error"

        out_dir = Path(self.edit_outdir.text().strip()).expanduser()
        out_dir.mkdir(parents=True, exist_ok=True)
        base = sanitize_filename(f"darkscan_{scan.project_name}_{scan.scan_id[:8]}")
        produced = {}

        try:
            if self.chk_pdf.isChecked():
                p = out_dir / f"{base}.pdf"
                pdf_report.generate(scan, findings, statuses, p)
                produced["pdf"] = str(p)
            if self.chk_html.isChecked():
                html = html_report.generate(scan, findings, statuses)
                p = out_dir / f"{base}.html"
                html_report.write(html, p)
                produced["html"] = str(p)
            if self.chk_json.isChecked():
                report = json_report.generate(scan, findings, statuses)
                p = out_dir / f"{base}.json"
                json_report.write(report, p)
                produced["json"] = str(p)
            if self.chk_sarif.isChecked():
                report = sarif_report.generate(scan, findings)
                p = out_dir / f"{base}.sarif"
                sarif_report.write(report, p)
                produced["sarif"] = str(p)
        except Exception as exc:
            QMessageBox.critical(self, "Report generation failed", str(exc))
            self.ctx.log(f"Report generation failed: {exc}", "ERROR")
            return

        # Persist report paths back to the scan record.
        scan.report_paths = json_mod.dumps(produced)
        # Re-save (the database uses INSERT OR REPLACE so this is safe).
        self.ctx.db.save_scan(scan, findings)

        self.output_label.setText("\n".join(f"{k.upper()}: {v}" for k, v in produced.items()))
        self.ctx.log(f"Generated {len(produced)} report(s) in {out_dir}", "OK")
        self.ctx.notify(f"Generated {len(produced)} report(s).")

    def on_show(self) -> None:
        self._populate()
