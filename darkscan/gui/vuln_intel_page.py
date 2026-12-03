"""Vulnerability Intelligence page — CVE-level detail from real data.

Displays dependency findings of a scan with full exploitability intelligence
(CVSS/severity from advisories, EPSS, CISA KEV, reachability).  A lookup box
queries OSV by CVE/GHSA ID over HTTP — strictly opt-in (requires the
internet-checks setting) and clearly marked when intelligence is
UNAVAILABLE.  Missing values are never invented.
"""

from __future__ import annotations

import json

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from darkscan.models import DependencyFinding
from darkscan.utils.logger import get_logger

log = get_logger()

_SEV_COLOR = {
    "critical": "#ff0044", "high": "#ff4400", "medium": "#ffcc00",
    "low": "#00ccff", "informational": "#888888",
}


class VulnIntelPage(QWidget):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self._findings: list[DependencyFinding] = []
        self._lookup_result: dict | None = None

        layout = QVBoxLayout(self)
        title = QLabel("VULNERABILITY INTELLIGENCE")
        title.setObjectName("h1")
        layout.addWidget(title)

        note = QLabel(
            "Exploitability context for dependency findings: advisory severity, "
            "CISA KEV status, EPSS probability and code reachability. Values "
            "come from real advisory feeds (opt-in network); unavailable "
            "intelligence is shown as such and never guessed."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)

        scan_row = QHBoxLayout()
        scan_row.addWidget(QLabel("Scan:"))
        self.combo_scan = QComboBox()
        self.combo_scan.currentIndexChanged.connect(self._load_scan)
        scan_row.addWidget(self.combo_scan, 2)
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self._refresh_scans)
        scan_row.addWidget(self.btn_refresh)
        self.btn_reach = QPushButton("Analyze reachability")
        self.btn_reach.setToolTip("Re-run the import-based reachability check for the loaded scan's files")
        self.btn_reach.clicked.connect(self._analyze_reachability)
        scan_row.addWidget(self.btn_reach)
        layout.addLayout(scan_row)

        lookup_row = QHBoxLayout()
        lookup_row.addWidget(QLabel("CVE / GHSA lookup:"))
        self.edit_cve = QLineEdit()
        self.edit_cve.setPlaceholderText("CVE-2021-44228 — uses OSV.dev (requires internet checks)")
        lookup_row.addWidget(self.edit_cve, 1)
        self.btn_lookup = QPushButton("Look up")
        self.btn_lookup.clicked.connect(self._lookup)
        lookup_row.addWidget(self.btn_lookup)
        layout.addLayout(lookup_row)

        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels([
            "CVE", "Severity", "CVSS/Severity source", "Package", "Installed",
            "Fixed", "KEV", "EPSS / Reachability"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.itemSelectionChanged.connect(self._on_select)
        layout.addWidget(self.table, 2)

        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        layout.addWidget(self.detail, 1)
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
        scan_id = self.combo_scan.currentData()
        self._findings = []
        if scan_id:
            try:
                findings = self.ctx.db.get_findings(scan_id)
                self._findings = [f for f in findings
                                  if getattr(f, "category", "") == "dependency"]
            except Exception as exc:
                self.ctx.log(f"Could not load findings: {exc}", "ERROR")
        self._fill_table()

    def _analyze_reachability(self) -> None:
        if not self._findings:
            QMessageBox.information(
                self, "No data",
                "The selected scan contains 0 dependency findings, so there is "
                "nothing to analyze. The dependency engine reports packages from "
                "manifests (requirements.txt, package.json, pyproject.toml, …) "
                "that match known-vulnerable versions — this scan's manifests "
                "had none. Scan a project with pinned, outdated dependencies to "
                "see CVE-level intelligence here.")
            return
        # Re-discover the project's source files for the import scan.
        scan_id = self.combo_scan.currentData()
        scan = self.ctx.db.get_scan(scan_id)
        if not scan:
            return
        from pathlib import Path
        from darkscan.scanner.file_discovery import discover_files
        from darkscan.config import Settings as _S
        project = Path(scan.project_path)
        if not project.is_dir():
            QMessageBox.warning(self, "Missing project",
                                f"The project directory no longer exists: {project}")
            return
        try:
            files = discover_files(root=project,
                                   excluded_dirs=set(_S().excluded_dirs),
                                   excluded_extensions=set(),
                                   max_file_size_mb=5, follow_symlinks=False)
            from darkscan.scanner import reachability
            n = reachability.analyze_reachability(self._findings, files, _S())
            self._fill_table()
            self.ctx.log(f"Reachability: {n} dependency finding(s) analyzed.", "OK")
        except Exception as exc:
            QMessageBox.critical(self, "Reachability failed", str(exc))

    def _fill_table(self) -> None:
        self.table.setRowCount(len(self._findings))
        for row, f in enumerate(self._findings):
            sev = f.severity.value.upper()
            cvss_src = f.cve or "advisory"
            kev = getattr(f, "known_exploited", "unknown")
            kev_txt = {"yes": "KEV ✓", "no": "not in KEV", "unknown": "KEV: unknown"}.get(kev, kev)
            epss = getattr(f, "epss_score", "") or "EPSS: unavailable"
            reach = getattr(f, "reachable", "unknown")
            reach_txt = {"yes": "reachable ✓", "no": "not imported", "unknown": "reachability: unknown"}.get(reach, reach)
            evidence = getattr(f, "reachability_evidence", "")
            cells = [f.cve or "—", sev, cvss_src,
                     getattr(f, "package", "") or "—",
                     getattr(f, "installed_version", "") or "—",
                     getattr(f, "fixed_version", "") or "unavailable",
                     kev_txt, f"{epss} · {reach_txt}" + (f" ({evidence[:40]})" if evidence and reach == "yes" else "")]
            for col, txt in enumerate(cells):
                item = QTableWidgetItem(txt)
                item.setData(Qt.UserRole, row)
                if col == 1:
                    item.setForeground(QBrush(QColor(_SEV_COLOR.get(f.severity.value, "#888888"))))
                if col == 5 and txt == "unavailable":
                    item.setForeground(QBrush(QColor("#888888")))
                self.table.setItem(row, col, item)
        self.table.resizeColumnsToContents()

    def _on_select(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        row = items[0].data(Qt.UserRole)
        if row is None or row >= len(self._findings):
            return
        f = self._findings[row]
        from darkscan.utils.helpers import sanitize_for_html
        esc = sanitize_for_html
        html = f"""
        <h2>{esc(f.title)}</h2>
        <p><b>Identifier:</b> {esc(f.cve) or 'not assigned (local advisory match)'}</p>
        <p><b>Severity:</b> {f.severity.value.upper()} — {esc(f.description)}</p>
        <p><b>Package:</b> {esc(getattr(f, 'package', ''))} · installed {esc(getattr(f, 'installed_version', ''))}
           · vulnerable range {esc(getattr(f, 'vulnerable_range', ''))} · fixed {esc(getattr(f, 'fixed_version', '')) or '<i>unavailable</i>'}</p>
        <p><b>Exploitability context:</b> CISA KEV: {esc(str(getattr(f, 'known_exploited', 'unknown')))}
           · EPSS: {esc(str(getattr(f, 'epss_score', '') or 'unavailable'))}</p>
        <p><b>Reachability:</b> {esc(str(getattr(f, 'reachable', 'unknown')))} — {esc(getattr(f, 'reachability_evidence', ''))}</p>
        <p><b>Remediation:</b> {esc(f.remediation)}</p>
        <p><b>References:</b> {'<br/>'.join(esc(r) for r in f.references) if f.references else '—'}</p>
        <p><i>Intelligence marked 'unavailable' requires enabling internet checks in Settings; values are never invented.</i></p>
        """
        self.detail.setHtml(html)

    def _lookup(self) -> None:
        cve = self.edit_cve.text().strip().upper()
        if not cve:
            return
        if not self.ctx.settings.enable_internet_checks:
            QMessageBox.warning(
                self, "Internet checks disabled",
                "Enable internet-based checks in Settings to query OSV.dev. "
                "DARKSCAN never fetches advisory data without your opt-in.")
            return
        try:
            from darkscan.integrations.osv import query_vuln_id
            advisory = query_vuln_id(cve)
        except Exception as exc:
            QMessageBox.warning(self, "Lookup failed", str(exc))
            return
        if not advisory:
            self.detail.setHtml(
                f"<h2>{cve}</h2><p>No advisory data returned by OSV.dev "
                "(the identifier may not exist, or the feed was unreachable). "
                "No information was invented.</p>")
            return
        from darkscan.utils.helpers import sanitize_for_html
        esc = sanitize_for_html
        sev_entries = json.dumps(advisory.get("severity", []))[:300]
        affected = ", ".join(
            a.get("package", {}).get("name", "")
            for a in advisory.get("affected", [])[:8] if isinstance(a, dict))
        fixed_versions = []
        for a in advisory.get("affected", []) or []:
            if not isinstance(a, dict):
                continue
            for rng in a.get("ranges", []) or []:
                for ev in rng.get("events", []) or []:
                    if "fixed" in ev:
                        fixed_versions.append(str(ev["fixed"]))
        html = (
            f"<h2>{esc(cve)} — OSV.dev advisory data</h2>"
            f"<p><b>Summary:</b> {esc(advisory.get('summary', '') or advisory.get('details', '')[:400])}</p>"
            f"<p><b>Severity entries (from the advisory, never invented):</b> {esc(sev_entries)}</p>"
            f"<p><b>Affected packages:</b> {esc(affected) or '—'}</p>"
            f"<p><b>Fixed versions (advisory):</b> {esc(', '.join(fixed_versions[:10])) or 'unavailable'}</p>"
            f"<p><b>References:</b> {'<br/>'.join(esc(r) for r in advisory.get('references', [])[:8]) if advisory.get('references') else '—'}</p>"
            f"<p><i>Data source: OSV.dev (fetched live, opt-in).</i></p>"
        )
        self.detail.setHtml(html)

    def on_show(self) -> None:
        self._refresh_scans()
