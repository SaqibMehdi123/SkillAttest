"""Output rendering: terminal, JSON, SARIF and markdown."""

from .console import (
    print_cert_info,
    print_scan_report,
    print_test_summaries,
    print_verify_result,
    use_color,
)
from .markdown import render_markdown_report
from .sarif import scan_to_sarif

__all__ = [
    "print_cert_info",
    "print_scan_report",
    "print_test_summaries",
    "print_verify_result",
    "render_markdown_report",
    "scan_to_sarif",
    "use_color",
]
