"""AI Security Assistant page — offline analysis, opt-in remote help.

Sections:
  - Executive summary of the latest scan (offline, deterministic).
  - Remediation plan (DETECT → ANALYZE → RECOMMEND → REVIEW →
    APPLY WITH APPROVAL → TEST → RESCAN) — display only, never auto-applied.
  - Finding verification classification (five evidence-based levels).
  - Optional remote AI explanation, strictly gated: requires a configured
    provider, an API-key environment variable and per-request approval;
    snippets are secret-masked before anything leaves the machine.
"""

from __future__ import annotations

from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan import ai_assist
from darkscan.utils.helpers import sanitize_for_html


class AiAssistantPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._scan_id = ""
        self._findings = []

        layout = QVBoxLayout(self)
        title = QLabel("AI SECURITY ASSISTANT")
        title.setObjectName("h1")
        layout.addWidget(title)

        note = QLabel(
            "Local analysis is deterministic and offline: summaries, "
            "root-cause notes, remediation steps and verification levels are "
            "computed from scan evidence on this machine. A remote AI provider "
            "is used ONLY when configured in Settings and you approve each "
            "individual request; snippets are secret-masked first and "
            "suggestions are never applied automatically."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        row = QHBoxLayout()
        row.addWidget(QLabel("Scan:"))
        self.combo_scan = QComboBox()
        row.addWidget(self.combo_scan, 1)
        self.btn_summary = QPushButton("Executive summary")
        self.btn_summary.setObjectName("primary")
        self.btn_summary.clicked.connect(self._summary)
        row.addWidget(self.btn_summary)
        self.btn_plan = QPushButton("Remediation plan")
        self.btn_plan.clicked.connect(self._plan)
        row.addWidget(self.btn_plan)
        self.btn_correlate = QPushButton("Correlate findings")
        self.btn_correlate.clicked.connect(self._correlate)
        row.addWidget(self.btn_correlate)
        layout.addLayout(row)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("Verify finding:"))
        self.combo_finding = QComboBox()
        row2.addWidget(self.combo_finding, 1)
        self.btn_verify = QPushButton("Classify evidence")
        self.btn_verify.clicked.connect(self._verify)
        row2.addWidget(self.btn_verify)
        self.btn_remote = QPushButton("Remote AI explanation…")
        self.btn_remote.setToolTip("Opt-in: requires a configured provider and per-request approval")
        self.btn_remote.clicked.connect(self._remote_explain)
        row2.addWidget(self.btn_remote)
        layout.addLayout(row2)

        self.output = QTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output, 1)

        disclaimer = QLabel(
            "AI output (local or remote) is decision support, not verified "
            "fact. DARKSCAN never claims a vulnerability was exploited and "
            "never modifies source code automatically."
        )
        disclaimer.setObjectName("muted")
        disclaimer.setWordWrap(True)
        layout.addWidget(disclaimer)

        self.combo_scan.currentIndexChanged.connect(self._load_scan)
        self.combo_finding.currentIndexChanged.connect(self._select_finding)
        self._refresh_scans()

    # ------------------------------------------------------------------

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
        self._load_scan()

    def _load_scan(self) -> None:
        self._scan_id = self.combo_scan.currentData() or ""
        self._findings = []
        if self._scan_id:
            try:
                self._findings = self.ctx.db.get_findings(self._scan_id)
            except Exception as exc:
                self.ctx.log(f"Could not load findings: {exc}", "ERROR")
        self.combo_finding.blockSignals(True)
        self.combo_finding.clear()
        for f in sorted(self._findings, key=lambda x: (-x.severity.rank, x.file_path))[:200]:
            self.combo_finding.addItem(f"[{f.severity.value.upper()}] {f.title} — {f.file_path}:{f.line_number}", f.fingerprint)
        self.combo_finding.blockSignals(False)

    def _scan_record(self):
        return self.ctx.db.get_scan(self._scan_id) if self._scan_id else None

    def _summary(self) -> None:
        record = self._scan_record()
        if not record:
            QMessageBox.information(self, "No scan", "Select a scan first (run a scan if the list is empty).")
            return
        try:
            text = ai_assist.summarize_scan(record, self._findings)
        except Exception as exc:
            text = f"Summary failed: {exc}"
        self.output.append(f"<h2>Executive summary — {sanitize_for_html(record.project_name)}</h2>"
                           f"<pre style='white-space:pre-wrap'>{sanitize_for_html(text)}</pre>")

    def _plan(self) -> None:
        record = self._scan_record()
        if not record:
            QMessageBox.information(self, "No scan", "Select a scan first.")
            return
        try:
            text = ai_assist.plan_text(record, self._findings)
        except Exception as exc:
            text = f"Plan failed: {exc}"
        self.output.append(
            "<h2>Remediation plan</h2>"
            f"<pre style='white-space:pre-wrap'>{sanitize_for_html(text)}</pre>"
            "<p><i>Review each step, apply changes yourself (with approval), "
            "then re-scan to verify.</i></p>")

    def _correlate(self) -> None:
        """Offline correlation: same file/CWE clusters + cross-engine agreement."""
        if not self._findings:
            QMessageBox.information(self, "No scan", "Select a scan first.")
            return
        by_file = {}
        for f in self._findings:
            by_file.setdefault(f.file_path, []).append(f)
        hot = sorted(by_file.items(), key=lambda kv: -len(kv[1]))[:8]
        cross_engine = {}
        for f in self._findings:
            if f.cwe:
                cross_engine.setdefault(f.cwe, set()).add(f.scanner)
        lines = ["<h2>Correlation</h2>"]
        lines.append("<p><b>Most-affected files:</b></p><ul>")
        for path, fl in hot:
            sevs = ", ".join(sorted({x.severity.value for x in fl}))
            lines.append(f"<li>{sanitize_for_html(path)} — {len(fl)} finding(s) ({sevs})</li>")
        lines.append("</ul><p><b>Weaknesses reported by multiple engines (higher confidence):</b></p><ul>")
        multi = [(cwe, engines) for cwe, engines in cross_engine.items() if len(engines) > 1]
        if multi:
            for cwe, engines in sorted(multi)[:12]:
                lines.append(f"<li>{sanitize_for_html(cwe)} — engines: {sanitize_for_html(', '.join(sorted(engines)))}</li>")
        else:
            lines.append("<li>none — no weakness was independently flagged by more than one engine</li>")
        lines.append("</ul>")
        self.output.append("".join(lines))

    def _select_finding(self) -> None:
        pass

    def _current_finding(self):
        fp = self.combo_finding.currentData()
        if not fp:
            return None
        return next((f for f in self._findings if f.fingerprint == fp), None)

    def _verify(self) -> None:
        f = self._current_finding()
        if not f:
            QMessageBox.information(self, "No finding", "Select a finding to verify.")
            return
        result = ai_assist.verify_finding(f)
        self.output.append(
            f"<h2>Verification — {sanitize_for_html(f.title)}</h2>"
            f"<p><b>Classification:</b> {sanitize_for_html(result['label'])}</p>"
            f"<p><b>Rationale:</b> {sanitize_for_html(result['rationale'])}</p>"
            f"<p><b>Evidence:</b> {sanitize_for_html(result['evidence'])}</p>")

    def _remote_explain(self) -> None:
        f = self._current_finding()
        if not f:
            QMessageBox.information(self, "No finding", "Select a finding first.")
            return
        s = self.ctx.settings
        if not (getattr(s, "ai_provider", "") and getattr(s, "ai_api_key_env", "")):
            QMessageBox.information(
                self, "Remote AI disabled",
                "No remote provider configured. Configure one in Settings "
                "(optional — DARKSCAN works fully without it).")
            return
        answer = QMessageBox.question(
            self, "Send data to remote AI?",
            "A code snippet (with secrets masked) will be sent to the "
            "configured remote AI provider.\n\n"
            f"Provider: {s.ai_provider}\n"
            f"API key env var: {s.ai_api_key_env}\n\n"
            "Approve THIS request?",
            QMessageBox.Yes | QMessageBox.No)
        if answer != QMessageBox.Yes:
            self.ctx.log("Remote AI request declined by user.", "INFO")
            return
        # Findings loaded from the database are already secret-scrubbed at
        # scan time (pipeline-wide masking), so an empty raw map is safe here;
        # remote_explain additionally masks every payload string as a second
        # layer of defense.
        raw_map = {}
        text = ai_assist.remote_explain(f, s, raw_map, approved=True)
        self.output.append(
            f"<h2>Remote AI — {sanitize_for_html(f.title)}</h2>"
            f"<pre style='white-space:pre-wrap'>{sanitize_for_html(text)}</pre>"
            "<p><i>Suggestions are unverified decision support; nothing was "
            "applied to your code.</i></p>")
        self.ctx.log("Remote AI explanation completed (user-approved, secret-masked).", "OK")

    def on_show(self) -> None:
        self._refresh_scans()
