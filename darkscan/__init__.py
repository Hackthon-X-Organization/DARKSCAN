"""DARKSCAN - Application Security Intelligence Platform.

A professional cybersecurity desktop application for Kali Linux that scans
application directories, analyzes source code and configuration files,
detects bugs and security vulnerabilities, analyzes dependencies, identifies
exposed secrets, and generates professional security reports.
"""

__version__ = "1.2.2"
__author__ = "DARKSCAN Project"
__license__ = "MIT"

# Re-export the most useful symbols so callers can `from darkscan import Finding`
from darkscan.models import Finding, Severity, Confidence, ScanRecord, DependencyFinding, SecretFinding  # noqa: E402,F401
