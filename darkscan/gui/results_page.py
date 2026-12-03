"""Vulnerability Results page — advanced filtering, search, sorting, expandable findings."""

from __future__ import annotations

from typing import List

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.models import Finding, FindingStatus
from darkscan.scanner.cwe_mapper import describe as cwe_describe
from darkscan.scanner.risk_priority import assess
from darkscan.utils.helpers import sanitize_for_html


class ResultsPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._findings: List[Finding] = []
        self._scan_id: str | None = None

        layout = QVBoxLayout(self)
        title = QLabel("VULNERABILITY RESULTS")
        title.setObjectName("h1")
        layout.addWidget(title)

        # Filter row
        filter_box = QFrame()
        fb_layout = QVBoxLayout(filter_box)
        fb_layout.setContentsMargins(0, 0, 0, 0)

        row1 = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search title, file, description, rule ID, CWE, scanner…")
        self.search.textChanged.connect(self._refilter)
        row1.addWidget(self.search, 1)

        self.combo_severity = QComboBox()
        self.combo_severity.addItem("All severities", "")
        for s in ("critical", "high", "medium", "low", "informational"):
            self.combo_severity.addItem(s, s)
        self.combo_severity.currentIndexChanged.connect(self._refilter)
        row1.addWidget(self.combo_severity)

        self.combo_confidence = QComboBox()
        self.combo_confidence.addItem("Any confidence", "")
        for c in ("high", "medium", "low"):
            self.combo_confidence.addItem(c, c)
        self.combo_confidence.currentIndexChanged.connect(self._refilter)
        row1.addWidget(self.combo_confidence)

        self.combo_status = QComboBox()
        self.combo_status.addItem("Any status", "")
        for s in ("open", "false_positive", "accepted_risk", "fixed"):
            self.combo_status.addItem(s, s)
        self.combo_status.currentIndexChanged.connect(self._refilter)
        row1.addWidget(self.combo_status)

        self.combo_scanner = QComboBox()
        self.combo_scanner.addItem("Any scanner", "")
        row1.addWidget(self.combo_scanner)

        self.combo_language = QComboBox()
        self.combo_language.addItem("Any language", "")
        row1.addWidget(self.combo_language)

        fb_layout.addLayout(row1)

        row2 = QHBoxLayout()
        self.combo_file = QComboBox()
        self.combo_file.addItem("Any file", "")
        self.combo_file.currentIndexChanged.connect(self._refilter)
        row2.addWidget(QLabel("File:"))
        row2.addWidget(self.combo_file, 1)

        self.combo_cwe = QComboBox()
        self.combo_cwe.addItem("Any CWE", "")
        self.combo_cwe.currentIndexChanged.connect(self._refilter)
        row2.addWidget(QLabel("CWE:"))
        row2.addWidget(self.combo_cwe)

        self.combo_owasp = QComboBox()
        self.combo_owasp.addItem("Any OWASP", "")
        self.combo_owasp.currentIndexChanged.connect(self._refilter)
        row2.addWidget(QLabel("OWASP:"))
        row2.addWidget(self.combo_owasp)
        fb_layout.addLayout(row2)
        layout.addWidget(filter_box)

        # Splitter: list + detail
        splitter = QSplitter(Qt.Horizontal)
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(
            ["#", "Severity", "Confidence", "Title", "File", "Line", "Scanner", "Rule ID"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_select)
        splitter.addWidget(self.table)

        detail = QFrame()
        d_layout = QVBoxLayout(detail)
        d_layout.setContentsMargins(0, 0, 0, 0)
        self.detail_title = QLabel("(select a finding)")
        self.detail_title.setObjectName("h2")
        d_layout.addWidget(self.detail_title)
        self.detail_body = QTextEdit()
        self.detail_body.setReadOnly(True)
        d_layout.addWidget(self.detail_body, 1)

        # Action buttons
        actions = QHBoxLayout()
        self.btn_fp = QPushButton("Mark False Positive")
        self.btn_fp.clicked.connect(lambda: self._set_status(FindingStatus.FALSE_POSITIVE))
        self.btn_accept = QPushButton("Mark Accepted Risk")
        self.btn_accept.clicked.connect(lambda: self._set_status(FindingStatus.ACCEPTED_RISK))
        self.btn_reopen = QPushButton("Reopen")
        self.btn_reopen.clicked.connect(lambda: self._set_status(FindingStatus.OPEN))
        self.btn_fixed = QPushButton("Mark Fixed")
        self.btn_fixed.clicked.connect(lambda: self._set_status(FindingStatus.FIXED))
        self.btn_explain = QPushButton("Explain (local AI)")
        self.btn_explain.setObjectName("primary")
        self.btn_explain.setToolTip(
            "Offline explanation of this finding (no network, no data leaves this machine)."
        )
        self.btn_explain.clicked.connect(self._explain_finding)
        for b in (self.btn_fp, self.btn_accept, self.btn_reopen, self.btn_fixed, self.btn_explain):
            actions.addWidget(b)
        actions.addStretch(1)
        d_layout.addLayout(actions)
        splitter.addWidget(detail)
        splitter.setSizes([800, 600])
        layout.addWidget(splitter, 1)

        # Load last scan if any
        last = self.ctx.db.get_setting("ui.last_scan_id", "")
        if last:
            self.load_scan(last)

    # ------------------------------------------------------------------

    def load_scan(self, scan_id: str) -> None:
        self._scan_id = scan_id
        scan = self.ctx.db.get_scan(scan_id)
        if not scan:
            self.ctx.log(f"Scan {scan_id} not found.", "ERROR")
            return
        self._findings = self.ctx.db.get_findings(scan_id)
        self._populate_combos()
        self._refilter()
        self.ctx.log(f"Loaded {len(self._findings)} findings for scan {scan.project_name}", "INFO")

    def _populate_combos(self) -> None:
        for combo, attr in ((self.combo_scanner, "scanner"),
                            (self.combo_language, "language")):
            combo.clear()
            combo.addItem(f"Any {attr}", "")
            values = sorted({getattr(f, attr) for f in self._findings if getattr(f, attr)})
            for v in values:
                combo.addItem(v, v)
        self.combo_file.clear()
        self.combo_file.addItem("Any file", "")
        files = sorted({f.file_path for f in self._findings})
        for v in files[:300]:
            self.combo_file.addItem(v, v)
        self.combo_cwe.clear()
        self.combo_cwe.addItem("Any CWE", "")
        cwes = sorted({f.cwe for f in self._findings if f.cwe})
        for v in cwes:
            self.combo_cwe.addItem(v, v)
        self.combo_owasp.clear()
        self.combo_owasp.addItem("Any OWASP", "")
        ow = sorted({f.owasp for f in self._findings if f.owasp})
        for v in ow:
            self.combo_owasp.addItem(v, v)

    def _refilter(self) -> None:
        sev = self.combo_severity.currentData()
        conf = self.combo_confidence.currentData()
        status = self.combo_status.currentData()
        scanner = self.combo_scanner.currentData()
        language = self.combo_language.currentData()
        cwe = self.combo_cwe.currentData()
        owasp = self.combo_owasp.currentData()
        file_filter = self.combo_file.currentData()
        search = self.search.text().lower()

        filtered = []
        for f in self._findings:
            if sev and f.severity.value != sev:
                continue
            if conf and f.confidence.value != conf:
                continue
            if status and f.status.value != status:
                continue
            if scanner and f.scanner != scanner:
                continue
            if language and f.language != language:
                continue
            if cwe and f.cwe != cwe:
                continue
            if owasp and f.owasp != owasp:
                continue
            if file_filter and f.file_path != file_filter:
                continue
            if search:
                haystack = " ".join((
                    f.title or "", f.description or "", f.file_path or "",
                    f.rule_id or "", f.cwe or "", f.scanner or "",
                    getattr(f, "secret_type", "") or "",
                )).lower()
                if search not in haystack:
                    continue
            filtered.append(f)

        filtered.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line_number))
        self.table.setRowCount(len(filtered))
        sev_colors = {
            "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
            "low": "#00ccff", "informational": "#888888",
        }
        from PySide6.QtGui import QBrush, QColor
        for row, f in enumerate(filtered):
            cells = [
                str(row + 1),
                f.severity.value,
                f.confidence.value,
                f.title,
                f.file_path,
                str(f.line_number),
                f.scanner,
                f.rule_id or "",
            ]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, f.fingerprint)
                if col == 1:
                    item.setForeground(QBrush(QColor(sev_colors.get(f.severity.value, "#888888"))))
                if f.status.value != "open":
                    item.setForeground(QBrush(QColor("#3a4456")))
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

    def _on_select(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        fingerprint = items[0].data(Qt.UserRole)
        f = next((x for x in self._findings if x.fingerprint == fingerprint), None)
        if not f:
            return
        self._render_detail(f)

    def _render_detail(self, f: Finding) -> None:
        sev_color = {"critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00", "low": "#00ccff", "informational": "#888888"}[f.severity.value]
        pr = assess(f)
        esc = sanitize_for_html
        pr_color = {"P1": "#ff0044", "P2": "#ff4400", "P3": "#ffcc00", "P4": "#00ccff", "P5": "#888888"}.get(pr.level, "#888888")
        rule_line = f" &nbsp; <b>Rule ID:</b> {esc(f.rule_id)}" if f.rule_id else ""
        html = f"""
        <h2 style="color:{sev_color}">{esc(f.title)}</h2>
        <p><b>Severity:</b> <span style="color:{sev_color}">{f.severity.value.upper()}</span>
           &nbsp; <b>Confidence:</b> {f.confidence.value}
           &nbsp; <b>Scanner:</b> {esc(f.scanner)}{rule_line}
           &nbsp; <b>Status:</b> {f.status.value}</p>
        <p><b>Risk priority:</b> <span style="color:{pr_color}"><b>{pr.level}</b></span>
           (triage tier — not a CVSS score)</p>
        <p><b>Location:</b> <code style="color:#00ccff">{esc(f.file_path)}:{f.line_number}</code></p>
        <p>{esc(f.description)}</p>
        <p><b>Technical explanation:</b> {esc(f.technical_explanation) or '—'}</p>
        <p><b>Potential impact:</b> {esc(f.potential_impact) or '—'}</p>
        <pre style="background:#0a0e14;color:#c8d3e0;padding:8px;border:1px solid #1d2433;">{esc(f.code_snippet) or '(no snippet)'}</pre>
        <p><b>Remediation:</b> {esc(f.remediation) or '—'}</p>
        <p><b>Priority reasons:</b> {esc(' · '.join(pr.reasons)) or '—'}</p>
        <p><b>Missing intelligence:</b> {esc(' · '.join(pr.missing_intelligence)) or 'none'}</p>
        <p><b>CWE:</b> {esc(f.cwe) or 'Not assigned'} — {esc(cwe_describe(f.cwe))}
           &nbsp; <b>OWASP:</b> {esc(f.owasp) or '—'}
           &nbsp; <b>CVE:</b> {esc(f.cve) or 'Not assigned'}</p>
        <p><b>References:</b><br/>{'<br/>'.join(esc(r) for r in f.references) if f.references else '—'}</p>
        <p><b>Comment:</b> {esc(f.comment) or '(none)'}</p>
        """
        self.detail_title.setText(f.title)
        self.detail_body.setHtml(html)

    def _explain_finding(self) -> None:
        """Offline explanation (local templates, no network, no data leaves
        the machine). Remote AI is a separate, explicitly approved feature."""
        items = self.table.selectedItems()
        if not items:
            return
        fingerprint = items[0].data(Qt.UserRole)
        f = next((x for x in self._findings if x.fingerprint == fingerprint), None)
        if not f:
            return
        try:
            from darkscan import ai_assist
            text = ai_assist.explain_finding(f) + "\n\n" + ai_assist.explain_remediation(f)
        except Exception as exc:
            text = f"Local explanation failed: {exc}"
        self.detail_body.append(
            "<hr/><h3 style='color:#00ff88'>Local AI explanation (offline)</h3>"
            f"<pre style='white-space:pre-wrap'>{sanitize_for_html(text)}</pre>"
        )

    def _set_status(self, status: FindingStatus) -> None:
        items = self.table.selectedItems()
        if not items or not self._scan_id:
            return
        fingerprint = items[0].data(Qt.UserRole)
        try:
            self.ctx.db.update_finding_status(self._scan_id, fingerprint, status)
            # Update in-memory
            for f in self._findings:
                if f.fingerprint == fingerprint:
                    f.status = status
                    break
            self._refilter()
            self._on_select()
            self.ctx.log(f"Finding marked as {status.value}", "OK")
        except Exception as exc:
            QMessageBox.critical(self, "Error", str(exc))

    def on_show(self) -> None:
        pass
