"""Settings page — every persisted application setting is editable here."""

from __future__ import annotations


from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from darkscan.config import (
    DEFAULT_DB_PATH, DEFAULT_LOG_DIR, DEFAULT_REPORT_DIR,
    PROFILE_DEEP, PROFILE_QUICK, PROFILE_STANDARD, Settings,
)


class SettingsPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._current: Settings = Settings.from_dict(ctx.settings.to_dict())

        layout = QVBoxLayout(self)
        title = QLabel("SETTINGS")
        title.setObjectName("h1")
        layout.addWidget(title)

        # Scanning
        scan_box = QGroupBox("Scanning")
        scan_form = QFormLayout(scan_box)
        self.combo_default_profile = QComboBox()
        self.combo_default_profile.addItem("Quick", PROFILE_QUICK)
        self.combo_default_profile.addItem("Standard", PROFILE_STANDARD)
        self.combo_default_profile.addItem("Deep", PROFILE_DEEP)
        idx = self.combo_default_profile.findData(self._current.default_profile)
        if idx >= 0:
            self.combo_default_profile.setCurrentIndex(idx)
        scan_form.addRow("Default profile:", self.combo_default_profile)

        self.spin_workers = QSpinBox()
        self.spin_workers.setRange(1, 16)
        self.spin_workers.setValue(self._current.max_workers)
        scan_form.addRow("Worker processes:", self.spin_workers)

        self.spin_timeout = QSpinBox()
        self.spin_timeout.setRange(60, 7200)
        self.spin_timeout.setSuffix(" s")
        self.spin_timeout.setValue(self._current.scan_timeout_seconds)
        scan_form.addRow("Scan timeout:", self.spin_timeout)

        self.spin_max_size = QSpinBox()
        self.spin_max_size.setRange(1, 100)
        self.spin_max_size.setSuffix(" MB")
        self.spin_max_size.setValue(self._current.max_file_size_mb)
        scan_form.addRow("Max file size:", self.spin_max_size)

        self.chk_follow_symlinks = QCheckBox("Follow symlinks")
        self.chk_follow_symlinks.setChecked(self._current.follow_symlinks)
        scan_form.addRow("", self.chk_follow_symlinks)

        self.edit_excluded_dirs = QLineEdit(", ".join(self._current.excluded_dirs))
        scan_form.addRow("Excluded dirs (comma):", self.edit_excluded_dirs)
        self.edit_excluded_exts = QLineEdit(", ".join(self._current.excluded_extensions))
        scan_form.addRow("Excluded extensions (comma):", self.edit_excluded_exts)

        layout.addWidget(scan_box)

        # Network
        net_box = QGroupBox("Network")
        net_form = QFormLayout(net_box)
        self.chk_internet = QCheckBox("Enable internet-based checks (OSV online lookup)")
        self.chk_internet.setChecked(self._current.enable_internet_checks)
        net_form.addRow("", self.chk_internet)
        layout.addWidget(net_box)

        # Output / paths
        out_box = QGroupBox("Output & Paths")
        out_form = QFormLayout(out_box)
        self.edit_db = QLineEdit(self._current.db_path)
        out_form.addRow("Database:", self._row_with_browse(self.edit_db, "Browse…", self._browse_db))
        self.edit_report = QLineEdit(self._current.report_dir)
        out_form.addRow("Report dir:", self._row_with_browse(self.edit_report, "Browse…", self._browse_report))
        self.edit_log = QLineEdit(self._current.log_dir)
        out_form.addRow("Log dir:", self._row_with_browse(self.edit_log, "Browse…", self._browse_log))

        self.combo_log_verbosity = QComboBox()
        for v in ("DEBUG", "INFO", "WARNING", "ERROR"):
            self.combo_log_verbosity.addItem(v)
        idx = self.combo_log_verbosity.findText(self._current.log_verbosity)
        if idx >= 0:
            self.combo_log_verbosity.setCurrentIndex(idx)
        out_form.addRow("Log verbosity:", self.combo_log_verbosity)
        layout.addWidget(out_box)

        # Notifications
        notif_box = QGroupBox("Notifications")
        notif_form = QFormLayout(notif_box)
        self.chk_notif_complete = QCheckBox("Notify on scan complete")
        self.chk_notif_complete.setChecked(self._current.notify_on_scan_complete)
        notif_form.addRow("", self.chk_notif_complete)
        self.chk_notif_critical = QCheckBox("Notify on critical findings")
        self.chk_notif_critical.setChecked(self._current.notify_on_critical)
        notif_form.addRow("", self.chk_notif_critical)
        layout.addWidget(notif_box)

        # Editor
        edit_box = QGroupBox("Editor")
        edit_form = QFormLayout(edit_box)
        self.edit_editor = QLineEdit(self._current.preferred_editor)
        self.edit_editor.setPlaceholderText("(auto-detect: code, geany, vim…)")
        edit_form.addRow("Preferred editor:", self.edit_editor)
        layout.addWidget(edit_box)

        # Save / reset
        actions = QHBoxLayout()
        self.btn_save = QPushButton("Save Settings")
        self.btn_save.setObjectName("primary")
        self.btn_save.clicked.connect(self._save)
        self.btn_reset = QPushButton("Reset to Defaults")
        self.btn_reset.clicked.connect(self._reset)
        actions.addWidget(self.btn_save)
        actions.addWidget(self.btn_reset)
        actions.addStretch(1)
        layout.addLayout(actions)

        layout.addStretch(1)

    def _row_with_browse(self, edit, label, callback) -> QWidget:
        w = QWidget()
        h = QHBoxLayout(w)
        h.setContentsMargins(0, 0, 0, 0)
        h.addWidget(edit, 1)
        btn = QPushButton(label)
        btn.clicked.connect(callback)
        h.addWidget(btn)
        return w

    def _browse_db(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Database location", self.edit_db.text(), "SQLite DB (*.db)")
        if path:
            self.edit_db.setText(path)

    def _browse_report(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Report directory", self.edit_report.text())
        if path:
            self.edit_report.setText(path)

    def _browse_log(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Log directory", self.edit_log.text())
        if path:
            self.edit_log.setText(path)

    def _collect(self) -> Settings:
        s = Settings()
        s.default_profile = self.combo_default_profile.currentData()
        s.max_workers = self.spin_workers.value()
        s.scan_timeout_seconds = self.spin_timeout.value()
        s.max_file_size_mb = self.spin_max_size.value()
        s.follow_symlinks = self.chk_follow_symlinks.isChecked()
        s.excluded_dirs = [d.strip() for d in self.edit_excluded_dirs.text().split(",") if d.strip()]
        s.excluded_extensions = [e.strip() for e in self.edit_excluded_exts.text().split(",") if e.strip()]
        s.enable_internet_checks = self.chk_internet.isChecked()
        s.db_path = self.edit_db.text().strip() or str(DEFAULT_DB_PATH)
        s.report_dir = self.edit_report.text().strip() or str(DEFAULT_REPORT_DIR)
        s.log_dir = self.edit_log.text().strip() or str(DEFAULT_LOG_DIR)
        s.log_verbosity = self.combo_log_verbosity.currentText()
        s.notify_on_scan_complete = self.chk_notif_complete.isChecked()
        s.notify_on_critical = self.chk_notif_critical.isChecked()
        s.preferred_editor = self.edit_editor.text().strip()
        return s

    def _save(self) -> None:
        s = self._collect()
        self.ctx.set_settings(s)
        # Persist
        try:
            self.ctx.db.set_setting("settings", s.to_dict())
        except Exception as exc:
            QMessageBox.critical(self, "Save failed", str(exc))
            return
        QMessageBox.information(self, "Saved", "Settings saved and will be used for the next scan.")
        self.ctx.log("Settings saved.", "OK")

    def _reset(self) -> None:
        confirm = QMessageBox.question(self, "Reset", "Reset all settings to defaults?",
                                       QMessageBox.Yes | QMessageBox.No)
        if confirm != QMessageBox.Yes:
            return
        s = Settings()
        self.ctx.set_settings(s)
        self.ctx.db.set_setting("settings", s.to_dict())
        self.ctx.log("Settings reset to defaults.", "WARN")
        # Reflect in UI by rebuilding the page (simplest)
        from PySide6.QtWidgets import QApplication
        QApplication.instance().quit()

    def on_show(self) -> None:
        pass
