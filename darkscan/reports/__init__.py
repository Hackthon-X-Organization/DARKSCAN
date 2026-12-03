"""Report generators.

Each module produces a single output format from a
:class:`darkscan.utils.workers.ScanResult` (or equivalent dict):

  - pdf_report   -> branded PDF (ReportLab)
  - html_report  -> standalone HTML (Jinja2)
  - json_report  -> structured JSON
  - sarif_report -> SARIF 2.1.0
"""
