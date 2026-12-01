"""External scanner integrations.

Each module wraps one external tool (bandit, semgrep, ruff, eslint, gitleaks,
osv). All integrations share the same contract:

  - ``run(root: Path, settings: Settings) -> List[Finding]``
  - The integration checks if its tool is available; if not, it returns
    ``[]`` and records the unavailability in the worker's status table.
  - Output is normalized into :class:`darkscan.models.Finding`.
  - Subprocess calls ALWAYS use argument arrays (never ``shell=True``).
  - Timeouts are honored.
"""
