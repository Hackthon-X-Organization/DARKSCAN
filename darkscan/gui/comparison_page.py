"""Scan Comparison page — side-by-side diff of two scans."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.scanner.comparison import compare


class ComparisonPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx

        layout = QVBoxLayout(self)
        title = QLabel("SCAN COMPARISON")
        title.setObjectName("h1")
        layout.addWidget(title)

        sub = QLabel("Compare two scans of the same project to see new, fixed and remaining findings.")
        sub.setObjectName("muted")
        layout.addWidget(sub)

        # Pick baseline + current
        picker = QHBoxLayout()
        picker.addWidget(QLabel("Baseline:"))
        self.combo_baseline = QComboBox()
        picker.addWidget(self.combo_baseline, 1)
        picker.addWidget(QLabel("Current:"))
        self.combo_current = QComboBox()
        picker.addWidget(self.combo_current, 1)
        self.btn_compare = QPushButton("Compare")
        self.btn_compare.setObjectName("primary")
        self.btn_compare.clicked.connect(self._compare)
        picker.addWidget(self.btn_compare)
        layout.addLayout(picker)

        # Summary banner
        self.summary_label = QLabel("")
        self.summary_label.setObjectName("h2")
        layout.addWidget(self.summary_label)

        splitter = QSplitter(Qt.Horizontal)

        # Left: side-by-side summary
        summary_widget = QFrame()
        sw_layout = QVBoxLayout(summary_widget)
        self.summary_table = QTableWidget(0, 2)
        self.summary_table.setHorizontalHeaderLabels(["Metric", "Value"])
        self.summary_table.horizontalHeader().setStretchLastSection(True)
        sw_layout.addWidget(self.summary_table)
        splitter.addWidget(summary_widget)

        # Right: detailed diff text
        detail_widget = QFrame()
        dw_layout = QVBoxLayout(detail_widget)
        self.diff_view = QTextEdit()
        self.diff_view.setReadOnly(True)
        dw_layout.addWidget(self.diff_view)
        splitter.addWidget(detail_widget)

        splitter.setSizes([400, 800])
        layout.addWidget(splitter, 1)

        self._populate()

    def _populate(self) -> None:
        scans = self.ctx.db.list_scans(limit=100)
        for combo in (self.combo_baseline, self.combo_current):
            combo.clear()
            for s in scans:
                combo.addItem(f"{s.project_name} — {s.finished_at[:19]} (score {s.security_score})", s.scan_id)
        if len(scans) >= 2:
            self.combo_baseline.setCurrentIndex(0)
            self.combo_current.setCurrentIndex(1)

    def _compare(self) -> None:
        baseline_id = self.combo_baseline.currentData()
        current_id = self.combo_current.currentData()
        if not baseline_id or not current_id or baseline_id == current_id:
            from PySide6.QtWidgets import QMessageBox
            QMessageBox.warning(self, "Cannot compare", "Pick two different scans.")
            return
        baseline = self.ctx.db.get_scan(baseline_id)
        current = self.ctx.db.get_scan(current_id)
        if not baseline or not current:
            return
        baseline_findings = self.ctx.db.get_findings(baseline_id)
        current_findings = self.ctx.db.get_findings(current_id)
        result = compare(baseline, baseline_findings, current, current_findings)

        s = result.summary
        self.summary_label.setText(
            f"{s['new']} new findings · {s['fixed']} fixed findings · {s['remaining']} remaining · "
            f"{s['moved']} moved · "
            f"score {'+' if s['score_delta']>=0 else ''}{s['score_delta']} ({result.score_direction})"
        )

        rows = [
            ("Baseline scan", baseline.project_name + " @ " + baseline.finished_at[:19]),
            ("Current scan", current.project_name + " @ " + current.finished_at[:19]),
            ("Baseline score", str(baseline.security_score)),
            ("Current score", str(current.security_score)),
            ("Score change", f"{'+' if result.score_delta>=0 else ''}{result.score_delta} ({result.score_direction})"),
            ("New findings", str(s["new"])),
            ("Fixed findings", str(s["fixed"])),
            ("Remaining findings", str(s["remaining"])),
            ("Moved findings (same issue, new line)", str(s["moved"])),
            ("New dependencies", str(s["new_dependencies"])),
            ("Removed dependencies", str(s["removed_dependencies"])),
            ("Severity changes", str(len(result.severity_changes))),
            ("Confidence changes", str(len(result.confidence_changes))),
        ]
        self.summary_table.setRowCount(len(rows))
        for r, (k, v) in enumerate(rows):
            self.summary_table.setItem(r, 0, QTableWidgetItem(k))
            self.summary_table.setItem(r, 1, QTableWidgetItem(v))

        # Diff text
        html_parts = ["<h2>New findings</h2>"]
        if not result.new_findings:
            html_parts.append("<p>(none)</p>")
        for f in result.new_findings:
            html_parts.append(f"<p><b>{f.title}</b><br/><code>{f.file_path}:{f.line_number}</code> — {f.severity.value}</p>")
        html_parts.append("<h2>Fixed findings</h2>")
        if not result.fixed_findings:
            html_parts.append("<p>(none)</p>")
        for f in result.fixed_findings:
            html_parts.append(f"<p><b>{f.title}</b><br/><code>{f.file_path}:{f.line_number}</code></p>")
        html_parts.append("<h2>Moved findings (not a regression)</h2>")
        if not result.moved_findings:
            html_parts.append("<p>(none)</p>")
        for m in result.moved_findings:
            html_parts.append(
                f"<p><b>{m['title']}</b> — moved from line {m['from_line']} to {m['to_line']} "
                f"in <code>{m['file']}</code></p>"
            )
        html_parts.append("<h2>Severity changes</h2>")
        if not result.severity_changes:
            html_parts.append("<p>(none)</p>")
        for c in result.severity_changes:
            html_parts.append(f"<p>{c['title']} — {c['from']} → {c['to']} ({c['file']})</p>")
        self.diff_view.setHtml("".join(html_parts))
        self.ctx.log(f"Comparison done: {s['new']} new, {s['fixed']} fixed, {s['moved']} moved.", "OK")

    def on_show(self) -> None:
        self._populate()
