"""Scanner Tools Manager page — show installed external tools + install hints."""

from __future__ import annotations

from PySide6.QtWidgets import (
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

from darkscan.utils.tool_checker import SUPPORTED_TOOLS, detect_all


class ToolsPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx

        layout = QVBoxLayout(self)
        title = QLabel("SCANNER TOOLS")
        title.setObjectName("h1")
        layout.addWidget(title)

        sub = QLabel("DARKSCAN integrates with external security tools. We never install them for you — "
                     "use the hints below to install what is missing.")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        layout.addWidget(sub)

        bar = QHBoxLayout()
        self.btn_refresh = QPushButton("Detect Tools")
        self.btn_refresh.setObjectName("primary")
        self.btn_refresh.clicked.connect(self._refresh)
        bar.addWidget(self.btn_refresh)
        bar.addStretch(1)
        layout.addLayout(bar)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Tool", "Installed", "Version", "Path", "Last OK", "Install hint"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.table, 1)

        self.hint_view = QTextEdit()
        self.hint_view.setReadOnly(True)
        self.hint_view.setMaximumHeight(160)
        layout.addWidget(QLabel("Installation instructions"))
        layout.addWidget(self.hint_view)

        self._refresh()

    def _refresh(self) -> None:
        try:
            tools = detect_all()
        except Exception as exc:
            self.ctx.log(f"Tool detection failed: {exc}", "ERROR")
            return
        self.table.setRowCount(len(tools))
        for row, (name, info) in enumerate(tools.items()):
            cells = [name, "Yes" if info.installed else "No", info.version, info.path,
                     "Yes" if info.last_ok else "—", info.install_hint]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                if col == 1:
                    item.setForeground(__import__("PySide6.QtGui", fromlist=["QBrush", "QColor"]).QBrush(
                        __import__("PySide6.QtGui", fromlist=["QColor"]).QColor("#00ff88" if info.installed else "#ff4400")))
                self.table.setItem(row, col, item)
        # Hint view
        lines = ["### Installation hints (Kali Linux)\n"]
        for spec in SUPPORTED_TOOLS:
            lines.append(f"{spec['name']}: {spec['install_hint']}")
        self.hint_view.setPlainText("\n".join(lines))
        installed = sum(1 for t in tools.values() if t.installed)
        self.ctx.log(f"Detected {installed}/{len(tools)} tools.", "INFO")

    def on_show(self) -> None:
        self._refresh()
