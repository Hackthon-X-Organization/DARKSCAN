"""New Scan page — pick a folder, pick a profile, configure exclusions, run."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.config import (
    PROFILE_DEEP, PROFILE_DESCRIPTIONS, PROFILE_ENGINES, PROFILE_QUICK,
    PROFILE_STANDARD, Settings,
)
from darkscan.utils.workers import (
    CancelledError,
    ScanContext,
    ScanProgress,
    ScanTimeoutError,
    run_scan_pipeline,
)


# Map profile -> display name.
PROFILE_NAMES = {
    PROFILE_QUICK: "Quick Scan",
    PROFILE_STANDARD: "Standard Scan",
    PROFILE_DEEP: "Deep Scan",
}


class _Worker(QThread):
    progress = Signal(object)  # ScanProgress
    finished_ok = Signal(object)  # ScanResult
    failed = Signal(str)
    cancelled = Signal(str)

    def __init__(self, project_path: str, settings: Settings, profile: str):
        super().__init__()
        self.project_path = project_path
        self.settings = settings
        self.profile = profile
        self.ctx = ScanContext()

    def run(self):  # type: ignore[override]
        try:
            result = run_scan_pipeline(
                self.project_path,
                self.settings,
                self.profile,
                progress=lambda p: self.progress.emit(p),
                cancel=self.ctx,
            )
            self.finished_ok.emit(result)
        except CancelledError as exc:
            # Cancellation is a normal, user-requested outcome — never show it
            # as a failure dialog (the message used to be an empty string).
            self.cancelled.emit(getattr(exc, "message", "Scan cancelled by user."))
        except ScanTimeoutError as exc:
            self.failed.emit(getattr(exc, "message", "Scan timed out."))
        except Exception as exc:
            self.failed.emit(str(exc))


class ScannerPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self.worker: _Worker | None = None

        layout = QVBoxLayout(self)

        title = QLabel("NEW SCAN")
        title.setObjectName("h1")
        layout.addWidget(title)

        subtitle = QLabel("Select a project folder, choose a scan profile and start a security audit.")
        subtitle.setObjectName("muted")
        layout.addWidget(subtitle)

        # Project selection
        proj_box = QGroupBox("Project")
        proj_layout = QHBoxLayout(proj_box)
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("/path/to/project")
        proj_layout.addWidget(self.path_edit)
        browse_btn = QPushButton("Browse…")
        browse_btn.clicked.connect(self._browse)
        proj_layout.addWidget(browse_btn)
        layout.addWidget(proj_box)

        # Profile selection
        profile_box = QGroupBox("Scan Profile")
        prof_layout = QVBoxLayout(profile_box)
        self.profile_combo = QComboBox()
        for key, name in PROFILE_NAMES.items():
            self.profile_combo.addItem(name, key)
        self.profile_combo.currentIndexChanged.connect(self._update_profile_description)
        prof_layout.addWidget(self.profile_combo)
        self.profile_desc = QLabel("")
        self.profile_desc.setObjectName("muted")
        self.profile_desc.setWordWrap(True)
        prof_layout.addWidget(self.profile_desc)

        # Engines list for the current profile
        engines_label = QLabel("Engines enabled for this profile:")
        engines_label.setObjectName("h2")
        prof_layout.addWidget(engines_label)
        self.engines_edit = QTextEdit()
        self.engines_edit.setReadOnly(True)
        self.engines_edit.setMaximumHeight(180)
        prof_layout.addWidget(self.engines_edit)
        layout.addWidget(profile_box)

        # Exclusions
        excl_box = QGroupBox("Exclusions")
        excl_layout = QFormLayout(excl_box)
        self.exclude_dirs_edit = QLineEdit(", ".join(self.ctx.settings.excluded_dirs))
        self.exclude_exts_edit = QLineEdit(", ".join(self.ctx.settings.excluded_extensions))
        self.max_size_spin = QSpinBox()
        self.max_size_spin.setRange(1, 100)
        self.max_size_spin.setValue(self.ctx.settings.max_file_size_mb)
        self.max_size_spin.setSuffix(" MB")
        excl_layout.addRow("Excluded directories (comma):", self.exclude_dirs_edit)
        excl_layout.addRow("Excluded extensions (comma):", self.exclude_exts_edit)
        excl_layout.addRow("Max file size:", self.max_size_spin)
        layout.addWidget(excl_box)

        # Run controls
        run_row = QHBoxLayout()
        self.btn_start = QPushButton("Start Scan")
        self.btn_start.setObjectName("primary")
        self.btn_start.clicked.connect(self._start)
        self.btn_pause = QPushButton("Pause")
        self.btn_pause.setEnabled(False)
        self.btn_pause.clicked.connect(self._pause)
        self.btn_resume = QPushButton("Resume")
        self.btn_resume.setEnabled(False)
        self.btn_resume.clicked.connect(self._resume)
        self.btn_cancel = QPushButton("Cancel")
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self._cancel)
        for b in (self.btn_start, self.btn_pause, self.btn_resume, self.btn_cancel):
            run_row.addWidget(b)
        run_row.addStretch(1)
        layout.addLayout(run_row)

        # Progress
        prog_box = QGroupBox("Progress")
        prog_layout = QVBoxLayout(prog_box)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        prog_layout.addWidget(self.progress_bar)
        self.status_grid = QGridLayout()
        self.lbl_files_disc = self._stat_label("Files discovered")
        self.lbl_files_anal = self._stat_label("Files analyzed")
        self.lbl_files_skip = self._stat_label("Files skipped")
        self.lbl_files_fail = self._stat_label("Files failed")
        self.lbl_current = self._stat_label("Current file")
        self.lbl_engine = self._stat_label("Current engine")
        self.lbl_elapsed = self._stat_label("Elapsed")
        self.lbl_phase = self._stat_label("Phase")
        prog_layout.addLayout(self.status_grid)
        layout.addWidget(prog_box)

        layout.addStretch(1)

        self._update_profile_description()

    def _stat_label(self, name: str) -> QLabel:
        row = self.status_grid.rowCount()
        lbl = QLabel(name)
        lbl.setObjectName("muted")
        val = QLabel("—")
        val.setObjectName("mono")
        self.status_grid.addWidget(lbl, row, 0)
        self.status_grid.addWidget(val, row, 1)
        return val

    # ------------------------------------------------------------------

    def _browse(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select project folder")
        if path:
            self.path_edit.setText(path)

    def _update_profile_description(self) -> None:
        key = self.profile_combo.currentData()
        self.profile_desc.setText(PROFILE_DESCRIPTIONS.get(key, ""))
        engines = PROFILE_ENGINES.get(key, {})
        lines = []
        for name, enabled in engines.items():
            mark = "✔" if enabled else "✖"
            lines.append(f"{mark}  {name}")
        self.engines_edit.setPlainText("\n".join(lines))

    # ------------------------------------------------------------------

    def _build_settings_for_scan(self) -> Settings:
        s = Settings.from_dict(self.ctx.settings.to_dict())
        excl_dirs = [d.strip() for d in self.exclude_dirs_edit.text().split(",") if d.strip()]
        excl_exts = [e.strip() for e in self.exclude_exts_edit.text().split(",") if e.strip()]
        s.excluded_dirs = excl_dirs or s.excluded_dirs
        s.excluded_extensions = excl_exts
        s.max_file_size_mb = self.max_size_spin.value()
        return s

    def _start(self) -> None:
        path = self.path_edit.text().strip()
        if not path or not Path(path).exists():
            QMessageBox.warning(self, "Invalid path", "Please select an existing project folder.")
            return
        profile = self.profile_combo.currentData()
        settings = self._build_settings_for_scan()
        self.worker = _Worker(path, settings, profile)
        self.worker.progress.connect(self._on_progress)
        self.worker.finished_ok.connect(self._on_finished)
        self.worker.failed.connect(self._on_failed)
        self.worker.cancelled.connect(self._on_cancelled)
        self.worker.start()
        self.btn_start.setEnabled(False)
        self.btn_pause.setEnabled(True)
        self.btn_cancel.setEnabled(True)
        self.ctx.set_status("● SCANNING", "#00ff88")
        self.ctx.log(f"Scan started: {path} ({profile})", "OK")

    def start_scan_for_path(self, path: str, profile: str) -> None:
        self.path_edit.setText(path)
        idx = self.profile_combo.findData(profile)
        if idx >= 0:
            self.profile_combo.setCurrentIndex(idx)
        self._start()

    def _pause(self) -> None:
        if self.worker:
            self.worker.ctx.cancel()  # We don't truly pause; cancel is safer.
            self.ctx.log("Pause requested (cancelling — true pause is not supported safely).", "WARN")
        self.btn_pause.setEnabled(False)
        self.btn_resume.setEnabled(True)

    def _resume(self) -> None:
        QMessageBox.information(self, "Resume", "To resume safely, restart the scan from the Start button. DARKSCAN does not pause mid-scan to avoid inconsistent partial results.")

    def _cancel(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.ctx.cancel()
            self.ctx.log("Scan cancellation requested…", "WARN")

    def _on_progress(self, prog: ScanProgress) -> None:
        self.progress_bar.setValue(int(prog.percent))
        self.lbl_files_disc.setText(str(prog.files_discovered))
        self.lbl_files_anal.setText(str(prog.files_analyzed))
        self.lbl_files_skip.setText(str(prog.files_skipped))
        self.lbl_files_fail.setText(str(prog.files_failed))
        self.lbl_current.setText(prog.current_file or "—")
        self.lbl_engine.setText(prog.current_engine or "—")
        self.lbl_elapsed.setText(f"{prog.elapsed_seconds:.1f}s")
        self.lbl_phase.setText(prog.phase)

    def _on_finished(self, result) -> None:
        self.btn_start.setEnabled(True)
        self.btn_pause.setEnabled(False)
        self.btn_cancel.setEnabled(False)
        self.ctx.set_status("● IDLE", "#6b7686")
        rec = result.record
        msg = (f"Scan complete: {rec.project_name} — score {rec.security_score}/100 "
               f"({rec.findings_critical} critical, {rec.findings_high} high)")
        self.ctx.log(msg, "OK")
        # Engine status summary so users see which engines actually ran.
        for name, status in sorted(result.scanner_statuses.items()):
            level = "OK" if status.startswith("ok") else ("WARN" if status == "disabled" else "ERROR")
            self.ctx.log(f"Engine {name}: {status}", level)
        self.ctx.notify(msg)
        self.ctx.db.set_setting("ui.last_scan_id", rec.scan_id)
        try:
            self.ctx.db.log_event("SCAN", msg)
        except Exception:
            pass
        try:
            self.ctx.set_workspace(rec.project_name)
        except Exception:
            pass
        # Refresh history + dashboard (both depend on scan data)
        try:
            history = self.ctx.main_window.pages.get("history_page")
            if history and hasattr(history, "on_show"):
                history.on_show()
        except Exception:
            pass
        try:
            self.ctx.main_window.pages["dashboard"].refresh()
        except Exception:
            pass
        # Switch to results page
        self.ctx.open_scan_in_results(rec.scan_id)

    def _on_cancelled(self, message: str) -> None:
        self.btn_start.setEnabled(True)
        self.btn_pause.setEnabled(False)
        self.btn_resume.setEnabled(False)
        self.btn_cancel.setEnabled(False)
        self.ctx.set_status("● IDLE", "#6b7686")
        self.ctx.log(message, "WARN")
        self.ctx.notify(message)
        try:
            self.ctx.db.log_event("SCAN", f"Scan cancelled: {message}")
            self.ctx.main_window.pages.get("history_page") and self.ctx.main_window.pages["history_page"].on_show()
        except Exception:
            pass

    def _on_failed(self, message: str) -> None:
        self.btn_start.setEnabled(True)
        self.btn_pause.setEnabled(False)
        self.btn_cancel.setEnabled(False)
        self.ctx.set_status("● ERROR", "#ff0044")
        self.ctx.log(f"Scan failed: {message}", "ERROR")
        try:
            self.ctx.db.log_event("SCAN", f"Scan failed: {message}")
            self.ctx.main_window.pages.get("history_page") and self.ctx.main_window.pages["history_page"].on_show()
        except Exception:
            pass
        QMessageBox.critical(self, "Scan failed", message)
