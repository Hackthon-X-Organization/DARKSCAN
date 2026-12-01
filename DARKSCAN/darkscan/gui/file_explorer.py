"""File Explorer page — directory tree + read-only file viewer with findings."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from darkscan.utils.helpers import format_timestamp, read_text_safely


class FileExplorerPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._findings_by_file: dict[str, list] = {}
        self._root: Path | None = None

        layout = QVBoxLayout(self)
        title = QLabel("FILE EXPLORER")
        title.setObjectName("h1")
        layout.addWidget(title)

        bar = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Select a project root to explore…")
        bar.addWidget(self.path_edit)
        btn_browse = QPushButton("Open Project")
        btn_browse.clicked.connect(self._browse)
        bar.addWidget(btn_browse)
        btn_open_editor = QPushButton("Open in Editor")
        btn_open_editor.clicked.connect(self._open_in_editor)
        bar.addWidget(btn_open_editor)
        layout.addLayout(bar)

        splitter = QSplitter(Qt.Horizontal)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Name", "Size", "Modified", "Findings"])
        self.tree.setColumnWidth(0, 320)
        self.tree.itemClicked.connect(self._on_select)
        splitter.addWidget(self.tree)

        right = QFrame()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        self.file_label = QLabel("(no file selected)")
        self.file_label.setObjectName("h2")
        right_layout.addWidget(self.file_label)
        self.viewer = QTextEdit()
        self.viewer.setReadOnly(True)
        self.viewer.setFont(QFont("JetBrains Mono", 10))
        right_layout.addWidget(self.viewer, 1)
        splitter.addWidget(right)
        splitter.setSizes([400, 800])
        layout.addWidget(splitter, 1)

        # Try to load the last scanned project so the user can browse it.
        last_scan_id = self.ctx.db.get_setting("ui.last_scan_id", "")
        if last_scan_id:
            scan = self.ctx.db.get_scan(last_scan_id)
            if scan:
                project_path = Path(scan.project_path)
                if project_path.exists():
                    self._load_project(project_path, scan.scan_id)
                else:
                    self.ctx.log(
                        f"Last scan path no longer exists: {project_path}", "INFO"
                    )

    # ------------------------------------------------------------------

    def _browse(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select project root")
        if path:
            self._load_project(Path(path), None)

    def _load_project(self, root: Path, scan_id: str | None) -> None:
        if not root.exists():
            QMessageBox.warning(self, "Not found", f"Path does not exist: {root}")
            return
        self._root = root
        self.path_edit.setText(str(root))
        # Build findings index
        self._findings_by_file = {}
        if scan_id:
            try:
                findings = self.ctx.db.get_findings(scan_id)
                for f in findings:
                    key = str(Path(root) / f.file_path) if not Path(f.file_path).is_absolute() else f.file_path
                    self._findings_by_file.setdefault(key, []).append(f)
            except Exception as exc:
                self.ctx.log(f"Failed to load findings: {exc}", "ERROR")

        self.tree.clear()
        # Build a tree from the root. We intentionally limit depth to 6 to keep
        # the UI responsive on large projects.
        self._populate(root, self.tree.invisibleRootItem(), depth=0)
        self.ctx.log(f"File explorer loaded: {root}", "INFO")

    def _populate(self, path: Path, parent_item, depth: int) -> None:
        if depth > 6:
            return
        try:
            entries = sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except (PermissionError, OSError):
            return
        for entry in entries:
            if entry.name in {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}:
                continue
            try:
                if entry.is_symlink() or not entry.exists():
                    continue
            except OSError:
                continue
            try:
                stat = entry.stat()
            except OSError:
                continue
            findings_count = 0
            if entry.is_file():
                findings_count = len(self._findings_by_file.get(str(entry), []))
            size_str = f"{stat.st_size // 1024} KB" if entry.is_file() else ""
            modified = format_timestamp(__import__("datetime").datetime.fromtimestamp(stat.st_mtime, tz=__import__("datetime").timezone.utc).isoformat())
            item = QTreeWidgetItem(parent_item, [entry.name, size_str, modified, str(findings_count) if findings_count else ""])
            if entry.is_dir():
                item.setIcon(0, __import__("PySide6.QtGui", fromlist=["QIcon"]).QIcon.fromTheme("folder"))
                self._populate(entry, item, depth + 1)
            else:
                item.setData(0, Qt.UserRole, str(entry))
                if findings_count:
                    for col in range(4):
                        item.setForeground(col, __import__("PySide6.QtGui", fromlist=["QBrush", "QColor"]).QBrush(__import__("PySide6.QtGui", fromlist=["QColor"]).QColor("#ffcc00")))

    def _on_select(self, item: QTreeWidgetItem) -> None:
        path_str = item.data(0, Qt.UserRole)
        if not path_str:
            self.file_label.setText("(directory selected)")
            self.viewer.setPlainText("")
            return
        path = Path(path_str)
        self.file_label.setText(str(path))
        text = read_text_safely(path) or "(binary or unreadable file)"
        self.viewer.setPlainText(text)
        # Highlight finding lines
        findings = self._findings_by_file.get(path_str, [])
        if findings:
            cursor = self.viewer.textCursor()
            fmt = QTextCharFormat()
            fmt.setBackground(__import__("PySide6.QtGui", fromlist=["QBrush", "QColor"]).QBrush(__import__("PySide6.QtGui", fromlist=["QColor"]).QColor("#3a2200")))
            fmt.setForeground(__import__("PySide6.QtGui", fromlist=["QBrush", "QColor"]).QBrush(__import__("PySide6.QtGui", fromlist=["QColor"]).QColor("#ffcc00")))
            for f in findings:
                line = max(0, f.line_number - 1)
                cursor.movePosition(QTextCursor.Start)
                cursor.movePosition(QTextCursor.Down, QTextCursor.MoveAnchor, line)
                cursor.movePosition(QTextCursor.Down, QTextCursor.KeepAnchor, 1)
                cursor.setCharFormat(fmt)
            self.ctx.log(f"Loaded {path.name} with {len(findings)} finding(s).", "INFO")

    def _open_in_editor(self) -> None:
        item = self.tree.currentItem()
        if not item:
            return
        path_str = item.data(0, Qt.UserRole)
        if not path_str:
            return
        editor = self.ctx.settings.preferred_editor or self._auto_detect_editor()
        if not editor:
            QMessageBox.information(self, "No editor", "Configure a preferred editor in Settings.")
            return
        from darkscan.utils.helpers import run_subprocess
        # Use argument array — never shell=True
        run_subprocess([editor, path_str], timeout=5)
        self.ctx.log(f"Opened {path_str} in {editor}", "INFO")

    def _auto_detect_editor(self) -> str:
        from darkscan.utils.helpers import which
        for candidate in ("code", "geany", "gedit", "subl", "vim", "nano", "emacs"):
            if which(candidate):
                return candidate
        return ""

    def on_show(self) -> None:
        pass
