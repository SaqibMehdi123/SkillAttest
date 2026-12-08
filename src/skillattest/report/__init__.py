"""Output rendering: terminal, JSON, SARIF and markdown."""

from .console import (
    print_cert_info,
    print_check_result,
    print_ignored,
    print_scan_report,
    print_test_summaries,
    print_verify_result,
    use_color,
)
from .markdown import render_markdown_report
from .sarif import default_sarif_root, scan_to_sarif

__all__ = [
    "default_sarif_root",
    "print_cert_info",
    "print_check_result",
    "print_ignored",
    "print_scan_report",
    "print_test_summaries",
    "print_verify_result",
    "render_markdown_report",
    "scan_to_sarif",
    "use_color",
]
