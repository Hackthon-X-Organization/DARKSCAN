"""Settings page — every persisted application setting is editable here.

Includes (additive in v1.1):
  - Appearance group with the dark/light theme selector (applied instantly
    through the centralized ThemeManager; persisted across restarts).
  - Incremental scanning toggle.
  - Detection rules management dialog: enable/disable built-in rules,
    create and validate custom regex rules, import Semgrep rule packs
    (pattern-regex rules are converted; the rest require the Semgrep binary).
"""

from __future__ import annotations

import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.config import (
    DEFAULT_DB_PATH, DEFAULT_LOG_DIR, DEFAULT_REPORT_DIR,
    PROFILE_DEEP, PROFILE_QUICK, PROFILE_STANDARD, Settings,
)
from darkscan.gui.theme import THEME_DARK, THEME_LIGHT, theme_label


class SettingsPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._current: Settings = Settings.from_dict(ctx.settings.to_dict())

        layout = QVBoxLayout(self)
        title = QLabel("SETTINGS")
        title.setObjectName("h1")
        layout.addWidget(title)

        # Appearance (theme) — additive in v1.1
        theme_box = QGroupBox("Appearance")
        theme_form = QFormLayout(theme_box)
        self.combo_theme = QComboBox()
        self.combo_theme.addItem("Dark (cyber)", THEME_DARK)
        self.combo_theme.addItem("Light", THEME_LIGHT)
        current = ctx.main_window.theme_manager.current if hasattr(ctx, "main_window") else THEME_DARK
        idx = self.combo_theme.findData(current)
        if idx >= 0:
            self.combo_theme.setCurrentIndex(idx)
        theme_form.addRow("Theme:", self.combo_theme)
        theme_note = QLabel(
            "The theme applies immediately when saved (Ctrl+T also toggles) and "
            "persists across restarts. Switching themes never interrupts scans.")
        theme_note.setObjectName("muted")
        theme_note.setWordWrap(True)
        theme_form.addRow("", theme_note)
        layout.addWidget(theme_box)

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

        self.chk_incremental = QCheckBox(
            "Incremental scans (re-analyze only changed files; deep scans stay full)")
        self.chk_incremental.setChecked(bool(self._current.incremental_scans))
        scan_form.addRow("", self.chk_incremental)

        self.edit_excluded_dirs = QLineEdit(", ".join(self._current.excluded_dirs))
        scan_form.addRow("Excluded dirs (comma):", self.edit_excluded_dirs)
        self.edit_excluded_exts = QLineEdit(", ".join(self._current.excluded_extensions))
        scan_form.addRow("Excluded extensions (comma):", self.edit_excluded_exts)
        layout.addWidget(scan_box)

        # Detection rules engine
        rules_box = QGroupBox("Detection Rules")
        rules_form = QFormLayout(rules_box)
        self.btn_rules = QPushButton("Manage detection rules…")
        self.btn_rules.setObjectName("primary")
        self.btn_rules.clicked.connect(self._open_rules_dialog)
        rules_note = QLabel(
            "Enable/disable built-in rules, create custom regex rules (validated "
            "as untrusted input) and import Semgrep packs. Disabled rules are "
            "skipped by the bug and vulnerability engines; custom rules run in "
            "standard and deep scans.")
        rules_note.setObjectName("muted")
        rules_note.setWordWrap(True)
        rules_form.addRow("", rules_note)
        rules_form.addRow("", self.btn_rules)
        layout.addWidget(rules_box)

        # Network
        net_box = QGroupBox("Network")
        net_form = QFormLayout(net_box)
        self.chk_internet = QCheckBox("Enable internet-based checks (OSV online lookup, CISA KEV / EPSS enrichment, CVE lookup)")
        self.chk_internet.setChecked(self._current.enable_internet_checks)
        net_form.addRow("", self.chk_internet)
        layout.addWidget(net_box)

        # Optional AI assistance (disabled by default)
        ai_box = QGroupBox("AI Assistance (optional — DARKSCAN works fully without it)")
        ai_form = QFormLayout(ai_box)
        ai_note = QLabel(
            "Local explanations always run offline and send nothing anywhere. A remote AI "
            "provider is used ONLY if you configure it here, provide an API key environment "
            "variable, and explicitly approve each request. Snippets are secret-masked before "
            "being sent; AI suggestions are never auto-applied."
        )
        ai_note.setWordWrap(True)
        ai_note.setObjectName("muted")
        ai_form.addRow("", ai_note)
        self.edit_ai_provider = QLineEdit(self._current.ai_provider or "")
        self.edit_ai_provider.setPlaceholderText("(disabled) e.g. https://api.openai.com/v1")
        ai_form.addRow("Provider URL:", self.edit_ai_provider)
        self.edit_ai_key_env = QLineEdit(self._current.ai_api_key_env or "")
        self.edit_ai_key_env.setPlaceholderText("(disabled) e.g. DARKSCAN_AI_API_KEY")
        ai_form.addRow("API key env var:", self.edit_ai_key_env)
        layout.addWidget(ai_box)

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

    # ------------------------------------------------------------------
    # Rules management dialog
    # ------------------------------------------------------------------

    def _open_rules_dialog(self) -> None:
        dialog = RulesDialog(self, self.ctx)
        dialog.exec()

    # ------------------------------------------------------------------

    def _collect(self) -> Settings:
        s = Settings.from_dict(self.ctx.settings.to_dict())  # keep unshown fields
        s.default_profile = self.combo_default_profile.currentData()
        s.max_workers = self.spin_workers.value()
        s.scan_timeout_seconds = self.spin_timeout.value()
        s.max_file_size_mb = self.spin_max_size.value()
        s.follow_symlinks = self.chk_follow_symlinks.isChecked()
        s.incremental_scans = self.chk_incremental.isChecked()
        s.excluded_dirs = [d.strip() for d in self.edit_excluded_dirs.text().split(",") if d.strip()]
        s.excluded_extensions = [e.strip() for e in self.edit_excluded_exts.text().split(",") if e.strip()]
        s.enable_internet_checks = self.chk_internet.isChecked()
        s.ai_provider = self.edit_ai_provider.text().strip()
        s.ai_api_key_env = self.edit_ai_key_env.text().strip()
        s.db_path = self.edit_db.text().strip() or str(DEFAULT_DB_PATH)
        s.report_dir = self.edit_report.text().strip() or str(DEFAULT_REPORT_DIR)
        s.log_dir = self.edit_log.text().strip() or str(DEFAULT_LOG_DIR)
        s.log_verbosity = self.combo_log_verbosity.currentText()
        s.notify_on_scan_complete = self.chk_notif_complete.isChecked()
        s.notify_on_critical = self.chk_notif_critical.isChecked()
        s.preferred_editor = self.edit_editor.text().strip()
        s.theme = self.combo_theme.currentData()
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
        QMessageBox.information(self, "Saved", "Settings saved and applied.")
        self.ctx.log("Settings saved.", "OK")
        self.ctx.db.log_event("SETTINGS", "Application settings saved (theme: "
                              f"{theme_label(s.theme)})")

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


# ---------------------------------------------------------------------------
# Rules management dialog
# ---------------------------------------------------------------------------


class RulesDialog(QDialog):
    """Enable/disable built-in rules; manage custom rules; import packs."""

    def __init__(self, parent, ctx):
        super().__init__(parent)
        self.ctx = ctx
        self.setWindowTitle("Detection Rules")
        self.resize(760, 560)

        from darkscan.config import Settings
        self._settings = Settings.from_dict(ctx.settings.to_dict())
        self._disabled = set(self._settings.disabled_rule_ids or [])

        layout = QVBoxLayout(self)
        tabs = QTabWidget()
        layout.addWidget(tabs, 1)

        # --- Built-in rules tab
        builtin_tab = QWidget()
        bl = QVBoxLayout(builtin_tab)
        bl.addWidget(QLabel("Uncheck a rule to disable it (persisted in settings; "
                            "bug and vulnerability engines honor this list)."))
        self.rule_list = QListWidget()
        try:
            from darkscan.scanner.rules_engine import list_builtin_rules
            for rule in list_builtin_rules():
                label = f"{rule['id']}  [{rule['severity'].upper()}]  ({rule['engine']}, {rule['language']}) — {rule['title'][:60]}"
                item = QListWidgetItem(label)
                item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                item.setCheckState(Qt.Unchecked if rule["id"] in self._disabled else Qt.Checked)
                item.setData(Qt.UserRole, rule["id"])
                self.rule_list.addItem(item)
        except Exception as exc:
            self.rule_list.addItem(f"Could not enumerate rules: {exc}")
        bl.addWidget(self.rule_list, 1)
        btn_row = QHBoxLayout()
        self.btn_enable_all = QPushButton("Enable all")
        self.btn_enable_all.clicked.connect(lambda: self._set_all_checks(Qt.Checked))
        self.btn_disable_all = QPushButton("Disable all")
        self.btn_disable_all.clicked.connect(lambda: self._set_all_checks(Qt.Unchecked))
        btn_row.addWidget(self.btn_enable_all)
        btn_row.addWidget(self.btn_disable_all)
        btn_row.addStretch(1)
        bl.addLayout(btn_row)
        tabs.addTab(builtin_tab, "Built-in rules")

        # --- Custom rules tab
        custom_tab = QWidget()
        cl = QVBoxLayout(custom_tab)
        cl.addWidget(QLabel(
            "Custom regex rules are stored in your user data directory, validated "
            "before every save (untrusted input) and executed in standard/deep "
            "scans by the 'custom_rules' engine."))
        self.custom_list = QListWidget()
        self.custom_list.itemSelectionChanged.connect(self._show_custom_rule)
        cl.addWidget(self.custom_list, 1)
        cbtns = QHBoxLayout()
        self.btn_add_rule = QPushButton("New rule…")
        self.btn_add_rule.clicked.connect(self._new_custom_rule)
        self.btn_del_rule = QPushButton("Delete selected")
        self.btn_del_rule.clicked.connect(self._delete_custom_rule)
        cbtns.addWidget(self.btn_add_rule)
        cbtns.addWidget(self.btn_del_rule)
        cbtns.addStretch(1)
        cl.addLayout(cbtns)
        tabs.addTab(custom_tab, "Custom rules")

        # --- Import tab
        import_tab = QWidget()
        il = QVBoxLayout(import_tab)
        il.addWidget(QLabel(
            "Import a Semgrep rule pack (YAML). Rules using pattern-regex are "
            "converted into validated DARKSCAN custom rules. Packs relying on "
            "Semgrep metavariable semantics are NOT converted (they need the "
            "optional Semgrep binary) — nothing is faked."))
        self.import_output = QTextEdit()
        self.import_output.setReadOnly(True)
        il.addWidget(self.import_output, 1)
        ib = QHBoxLayout()
        self.btn_import = QPushButton("Import pack…")
        self.btn_import.clicked.connect(self._import_pack)
        ib.addWidget(self.btn_import)
        ib.addStretch(1)
        il.addLayout(ib)
        tabs.addTab(import_tab, "Import Semgrep pack")

        # Dialog buttons
        brow = QHBoxLayout()
        btn_save = QPushButton("Save rules settings")
        btn_save.setObjectName("primary")
        btn_save.clicked.connect(self._save_disabled)
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        brow.addStretch(1)
        brow.addWidget(btn_close)
        brow.addWidget(btn_save)
        layout.addLayout(brow)

        self._reload_custom()

    # ------------------------------------------------------------------

    def _set_all_checks(self, state: Qt.CheckState) -> None:
        for i in range(self.rule_list.count()):
            self.rule_list.item(i).setCheckState(state)

    def _save_disabled(self) -> None:
        disabled = []
        for i in range(self.rule_list.count()):
            item = self.rule_list.item(i)
            if item.checkState() == Qt.Unchecked:
                disabled.append(item.data(Qt.UserRole))
        try:
            self.ctx.db.set_setting("settings", {**self.ctx.settings.to_dict(),
                                                 "disabled_rule_ids": disabled})
        except Exception as exc:
            QMessageBox.critical(self, "Save failed", str(exc))
            return
        # Live-apply to the running app
        self.ctx.settings.disabled_rule_ids = disabled
        self.ctx.db.log_event("RULES", f"Rule configuration saved ({len(disabled)} disabled)")
        self.ctx.log(f"Rules saved: {len(disabled)} rule(s) disabled.", "OK")

    # Custom rules -------------------------------------------------------

    def _reload_custom(self) -> None:
        from darkscan.scanner.rules_engine import load_custom_rules, rules_file_hash
        self.custom_list.clear()
        for rule in load_custom_rules():
            self.custom_list.addItem(
                f"{rule['id']}  [{rule['severity'].upper()}]  ({rule['language']}) — "
                f"{rule.get('title','')[:60]}")
        h = rules_file_hash()
        self.ctx.log(f"Custom rules store integrity: {h or 'empty'}", "INFO")

    def _show_custom_rule(self) -> None:
        from darkscan.scanner.rules_engine import load_custom_rules
        items = self.custom_list.selectedItems()
        if not items:
            return
        idx = self.custom_list.row(items[0])
        rules = load_custom_rules()
        if 0 <= idx < len(rules):
            self.import_output.setPlainText(json.dumps(rules[idx], indent=2))

    def _new_custom_rule(self) -> None:
        from darkscan.scanner.rules_engine import load_custom_rules, save_custom_rules, validate_rule
        fields = {
            "id": "", "title": "", "description": "",
            "severity": "medium", "language": "any", "pattern": "",
        }
        labels = [("id (e.g. ORG-NO-CONSOLE)", "id"),
                  ("title", "title"), ("description", "description")]
        dialog = _RuleEditorDialog(self, fields, labels)
        if dialog.exec() and dialog.result_values:
            ok, errors = validate_rule(dialog.result_values)
            if not ok:
                QMessageBox.warning(self, "Invalid rule", "\n".join(errors))
                return
            rules = load_custom_rules() + [dialog.result_values]
            ok, errors = save_custom_rules(rules)
            if not ok:
                QMessageBox.warning(self, "Save failed", "\n".join(errors))
            else:
                self._reload_custom()
                self.ctx.log(f"Custom rule {dialog.result_values['id']} saved (validated).", "OK")

    def _delete_custom_rule(self) -> None:
        from darkscan.scanner.rules_engine import load_custom_rules, save_custom_rules
        items = self.custom_list.selectedItems()
        if not items:
            return
        idx = self.custom_list.row(items[0])
        rules = load_custom_rules()
        if not (0 <= idx < len(rules)):
            return
        removed = rules.pop(idx)
        ok, errors = save_custom_rules(rules)
        if not ok:
            QMessageBox.warning(self, "Save failed", "\n".join(errors))
        else:
            self._reload_custom()
            self.ctx.log(f"Custom rule {removed.get('id')} deleted.", "WARN")

    def _import_pack(self) -> None:
        from darkscan.scanner.rules_engine import import_semgrep_rules
        path, _ = QFileDialog.getOpenFileName(self, "Select Semgrep rule pack", "", "YAML (*.yaml *.yml)")
        if not path:
            return
        result = import_semgrep_rules(path)
        lines = [
            f"Pack: {path}",
            f"Total rules: {result.get('imported', 0)}",
            f"Converted to DARKSCAN custom rules: {result.get('converted', 0)}",
            f"Skipped (need Semgrep binary): {result.get('skipped', 0)}",
        ]
        errors = result.get("errors") or []
        if errors:
            lines.append("Errors:")
            lines.extend(f"  - {e}" for e in errors[:10])
        if result.get("note"):
            lines.append(result["note"])
        self.import_output.setPlainText("\n".join(lines))
        self._reload_custom()
        self.ctx.log(f"Semgrep import: {result.get('converted', 0)} converted, "
                     f"{result.get('skipped', 0)} skipped.", "OK")


class _RuleEditorDialog(QDialog):
    def __init__(self, parent, fields: dict, labels):
        super().__init__(parent)
        self.setWindowTitle("New custom rule")
        self.result_values = None
        form = QFormLayout(self)
        edits = {}
        for label, key in labels:
            edit = QLineEdit(fields.get(key, ""))
            edits[key] = edit
            form.addRow(label + ":", edit)
        sev = QComboBox()
        for s in ("critical", "high", "medium", "low", "informational"):
            sev.addItem(s, s)
        edits["severity"] = sev
        form.addRow("severity:", sev)
        lang = QComboBox()
        for l in ("any", "python", "javascript", "typescript", "java", "php",
                  "go", "ruby", "rust", "shell", "yaml", "json", "dockerfile", "config"):
            lang.addItem(l, l)
        edits["language"] = lang
        form.addRow("language:", lang)
        pattern = QLineEdit(fields.get("pattern", ""))
        pattern.setPlaceholderText("Regular expression, e.g. eval\\s*\\(")
        edits["pattern"] = pattern
        form.addRow("pattern (regex):", pattern)
        row = QHBoxLayout()
        ok = QPushButton("Validate & save")
        ok.setObjectName("primary")
        cancel = QPushButton("Cancel")
        ok.clicked.connect(self._ok)
        cancel.clicked.connect(self.reject)
        row.addStretch(1)
        row.addWidget(cancel)
        row.addWidget(ok)
        form.addRow(row)
        self._edits = edits

    def _ok(self) -> None:
        values = {
            "id": self._edits["id"].text().strip(),
            "title": self._edits["title"].text().strip(),
            "description": self._edits["description"].text().strip(),
            "severity": self._edits["severity"].currentData(),
            "language": self._edits["language"].currentData(),
            "pattern": self._edits["pattern"].text(),
        }
        self.result_values = values
        self.accept()
