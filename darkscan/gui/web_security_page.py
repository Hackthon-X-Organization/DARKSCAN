"""Web Security (DAST) page — authorized dynamic assessment.

Safe-by-design: passive checks by default, active probing strictly opt-in,
explicit authorization checkbox required, rate limiting, request cap,
cancellation.  All work runs in a background thread; the GUI stays
responsive.
"""

from __future__ import annotations

import threading

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.scanner.web_dast import DastNotAuthorized, DastReport, DastTarget, run_dast
from darkscan.utils.logger import get_logger

log = get_logger()


class _DastWorker(QThread):
    progress_line = Signal(str)
    finished_ok = Signal(object)  # DastReport
    failed = Signal(str)

    def __init__(self, target: DastTarget):
        super().__init__()
        self.target = target
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            report = run_dast(
                self.target,
                cancel_event=self.cancel_event,
                progress=lambda m: self.progress_line.emit(m),
            )
            self.finished_ok.emit(report)
        except DastNotAuthorized as exc:
            self.failed.emit(str(exc))
        except Exception as exc:
            log.exception("DAST failed")
            self.failed.emit(str(exc))


class WebSecurityPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._worker: _DastWorker | None = None

        layout = QVBoxLayout(self)
        title = QLabel("WEB SECURITY (DAST)")
        title.setObjectName("h1")
        layout.addWidget(title)

        note = QLabel(
            "Passive checks (security headers, TLS, cookies, CORS, information "
            "exposure) run by default. Active probing is strictly opt-in and only "
            "sends benign single-request markers — never destructive payloads. "
            "You must be authorized to test the target."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        form = QFrame()
        form.setObjectName("pageCard")
        f = QVBoxLayout(form)
        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Target URL:"))
        self.edit_url = QLineEdit()
        self.edit_url.setPlaceholderText("https://example.com (target you own or are authorized to test)")
        row1.addWidget(self.edit_url, 1)
        f.addLayout(row1)

        row2 = QHBoxLayout()
        self.chk_authorized = QCheckBox("I am authorized to test this target (required)")
        row2.addWidget(self.chk_authorized)
        self.chk_active = QCheckBox("Enable active probes (benign markers only)")
        row2.addWidget(self.chk_active)
        f.addLayout(row2)

        row3 = QHBoxLayout()
        row3.addWidget(QLabel("Rate limit (ms between requests):"))
        self.spin_rate = QSpinBox()
        self.spin_rate.setRange(0, 10_000)
        self.spin_rate.setValue(int(getattr(ctx.settings, "dast_rate_limit_ms", 250)))
        row3.addWidget(self.spin_rate)
        row3.addWidget(QLabel("Request timeout (s):"))
        self.spin_timeout = QSpinBox()
        self.spin_timeout.setRange(1, 120)
        self.spin_timeout.setValue(int(getattr(ctx.settings, "dast_timeout_seconds", 10)))
        row3.addWidget(self.spin_timeout)
        row3.addWidget(QLabel("Max requests:"))
        self.spin_maxreq = QSpinBox()
        self.spin_maxreq.setRange(5, 500)
        self.spin_maxreq.setValue(int(getattr(ctx.settings, "dast_max_requests", 60)))
        row3.addWidget(self.spin_maxreq)
        row3.addStretch(1)
        f.addLayout(row3)
        layout.addWidget(form)

        buttons = QHBoxLayout()
        self.btn_start = QPushButton("Start Assessment")
        self.btn_start.setObjectName("primary")
        self.btn_start.clicked.connect(self._start)
        self.btn_cancel = QPushButton("Cancel")
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self._cancel)
        buttons.addWidget(self.btn_start)
        buttons.addWidget(self.btn_cancel)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        self.status = QLabel("Idle.")
        self.status.setObjectName("muted")
        layout.addWidget(self.status)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Severity", "Rule ID", "Title", "Target", "Confidence", "Evidence"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.table, 2)

        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setObjectName("mono")
        layout.addWidget(self.detail, 1)

        self.table.itemSelectionChanged.connect(self._on_select)
        self._show_empty()

    # ------------------------------------------------------------------

    def _show_empty(self) -> None:
        self.table.setRowCount(0)
        self.detail.setHtml(
            "<div style='color:#6b7686'>No assessment has run yet. Configure a "
            "target you are authorized to test and press "
            "<b>Start Assessment</b>.</div>")

    def _start(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            QMessageBox.information(self, "Busy", "An assessment is already running.")
            return
        url = self.edit_url.text().strip()
        if not url:
            QMessageBox.warning(self, "Missing target", "Enter a target URL.")
            return
        if not self.chk_authorized.isChecked():
            QMessageBox.warning(
                self, "Authorization required",
                "DAST sends requests to a live system. Confirm you are "
                "authorized to test this target before starting.")
            return
        target = DastTarget(
            url=url,
            authorized=True,
            active_testing=self.chk_active.isChecked(),
            rate_limit_ms=self.spin_rate.value(),
            timeout_seconds=self.spin_timeout.value(),
            max_requests=self.spin_maxreq.value(),
        )
        self._report: DastReport | None = None
        self.status.setText("Running — passive-first, rate-limited…")
        self.btn_start.setEnabled(False)
        self.btn_cancel.setEnabled(True)
        self.ctx.set_status("● DAST", "#00ccff")
        self.ctx.log(f"DAST assessment started for {url}", "INFO")
        self._worker = _DastWorker(target)
        self._worker.progress_line.connect(lambda m: self.status.setText(m))
        self._worker.finished_ok.connect(self._on_done)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _cancel(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self.status.setText("Cancelling — in-flight requests finish, no new ones start.")

    def _on_done(self, report) -> None:
        self.btn_start.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.ctx.set_status("● IDLE", "#6b7686")
        self.status.setText(f"Done — {len(report.findings)} candidate findings, "
                            f"{len(report.requests)} requests sent.")
        self._report = report
        self._fill_table(report)
        self.ctx.log(f"DAST finished: {len(report.findings)} candidate findings.", "OK")
        self.ctx.db.log_event("DAST", f"Web assessment of {report.requests[0]['url'] if report.requests else '?'} finished")

    def _on_failed(self, message: str) -> None:
        self.btn_start.setEnabled(True)
        self.btn_cancel.setEnabled(False)
        self.ctx.set_status("● IDLE", "#6b7686")
        self.status.setText(f"Failed: {message}")
        self.ctx.log(f"DAST failed: {message}", "ERROR")

    def _fill_table(self, report) -> None:
        sev_color = {
            "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
            "low": "#00ccff", "informational": "#888888",
        }
        self.table.setRowCount(len(report.findings))
        for row, f in enumerate(report.findings):
            cells = [f.severity.value.upper(), f.rule_id or "", f.title,
                     f.file_path, f.confidence.value, ""]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, row)
                if col == 0:
                    from PySide6.QtGui import QBrush, QColor
                    item.setForeground(QBrush(QColor(sev_color.get(f.severity.value, "#888888"))))
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

    def _on_select(self) -> None:
        items = self.table.selectedItems()
        if not items or self._report is None:
            return
        row = items[0].data(Qt.UserRole)
        if row is None or row >= len(self._report.findings):
            return
        f = self._report.findings[row]
        from darkscan.utils.helpers import sanitize_for_html
        esc = sanitize_for_html
        self.detail.setHtml(
            f"<h2>{esc(f.title)}</h2>"
            f"<p><b>Severity:</b> {f.severity.value} · <b>Rule:</b> {esc(f.rule_id)} · "
            f"<b>CWE:</b> {esc(f.cwe)} · <b>OWASP:</b> {esc(f.owasp)}</p>"
            f"<p>{esc(f.description)}</p>"
            f"<p><b>Remediation:</b> {esc(f.remediation)}</p>"
        )

    def on_show(self) -> None:
        pass
