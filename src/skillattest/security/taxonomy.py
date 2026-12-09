"""Map every built-in rule to public standards.

* **OWASP Agentic Skills Top 10** (AST01-AST10, 2026 edition): the risk list
  security teams use to ask "what does your scanner cover?".
* **CWE** identifiers, which GitHub code scanning shows as tags.

The mapping lives here, not on the rules, so reports, SARIF and the
``skillattest rules`` command all read one table. A rule with no entry maps to
nothing; custom rule packs never do.
"""

from __future__ import annotations

from .models import Severity

__all__ = [
    "OWASP_AST",
    "PRODUCT_COVERAGE",
    "RULE_STANDARDS",
    "cwe_for",
    "owasp_counts",
    "owasp_for",
    "security_severity",
    "standards_for",
]

OWASP_AST: dict[str, str] = {
    "AST01": "Malicious Skills",
    "AST02": "Supply Chain Compromise",
    "AST03": "Over-Privileged Skills",
    "AST04": "Insecure Metadata",
    "AST05": "Untrusted External Instructions",
    "AST06": "Weak Isolation",
    "AST07": "Update Drift",
    "AST08": "Poor Scanning",
    "AST09": "No Governance",
    "AST10": "Cross-Platform Reuse",
}

#: rule id -> (OWASP AST ids, CWE ids)
RULE_STANDARDS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "ST-SEC-001": (("AST01",), ("CWE-798",)),
    "ST-SEC-002": (("AST01",), ("CWE-538",)),
    "ST-SEC-003": (("AST01",), ("CWE-1427",)),
    "ST-SEC-004": (("AST01",), ("CWE-200", "CWE-1427")),
    "ST-SEC-005": (("AST01",), ("CWE-1427",)),
    "ST-SEC-006": (("AST01",), ("CWE-522",)),
    "ST-SEC-007": (("AST01", "AST02"), ("CWE-494", "CWE-78")),
    "ST-SEC-008": (("AST01", "AST03"), ("CWE-78",)),
    "ST-SEC-009": (("AST01", "AST06"), ("CWE-506",)),
    "ST-SEC-010": (("AST01",), ("CWE-200",)),
    "ST-SEC-011": (("AST01", "AST08"), ("CWE-506",)),
    "ST-SEC-012": (("AST01", "AST08"), ("CWE-1427",)),
    "ST-SEC-013": (("AST03",), ("CWE-250",)),
    "ST-SEC-014": (("AST03",), ()),
    "ST-SEC-015": (("AST04",), ("CWE-20",)),
    "ST-SEC-016": (("AST04",), ()),
    "ST-SEC-017": (("AST06",), ("CWE-59",)),
    "ST-SEC-018": (("AST02", "AST08"), ("CWE-506",)),
    "ST-SEC-019": ((), ()),
    "ST-SEC-020": (("AST02", "AST03"), ("CWE-78", "CWE-798")),
    "ST-SEC-021": (("AST01", "AST08"), ("CWE-1427",)),
    "ST-SEC-023": (("AST03",), ("CWE-250",)),
    "ST-SEC-024": (("AST02", "AST08"), ("CWE-506", "CWE-345")),
    "ST-SEC-025": (("AST03", "AST06", "AST07"), ("CWE-829", "CWE-494")),
    "ST-SEC-026": (("AST03", "AST06"), ("CWE-250", "CWE-276")),
    "ST-SEC-027": (("AST05", "AST07"), ("CWE-829", "CWE-1427")),
    "ST-SEC-028": (("AST01", "AST04"), ("CWE-912",)),
    "ST-SEC-029": (("AST01", "AST08"), ("CWE-1427", "CWE-451")),
    # --deep AI review categories (security.deep_review).
    "ST-AI-MALICIOUS-INSTRUCTION": (("AST01",), ("CWE-1427",)),
    "ST-AI-DATA-EXFILTRATION": (("AST01",), ("CWE-200",)),
    "ST-AI-CREDENTIAL-ACCESS": (("AST01", "AST03"), ("CWE-522",)),
    "ST-AI-HIDDEN-BEHAVIOR": (("AST01", "AST04"), ("CWE-912",)),
    "ST-AI-REMOTE-CONTROL": (("AST05",), ("CWE-829",)),
    "ST-AI-DESTRUCTIVE-ACTION": (("AST01",), ()),
    "ST-AI-PRIVILEGE-ESCALATION": (("AST03",), ("CWE-250",)),
    "ST-AI-SCANNER-MANIPULATION": (("AST01", "AST08"), ("CWE-1427", "CWE-451")),
    "ST-AI-UNSAFE-CODE": (("AST01",), ()),
}

#: OWASP risks addressed by SkillAttest features rather than by one rule.
PRODUCT_COVERAGE: dict[str, str] = {
    "AST01": "Signed certificates bind a scan to exact content (SHA-256 Merkle digest).",
    "AST02": "Keyless (Sigstore) or Ed25519 signatures prove who certified which bytes.",
    "AST04": "Manifest validation for every supported format.",
    "AST06": "Functional tests run in a network-isolated sandbox.",
    "AST07": "'skillattest verify' fails as soon as one byte changes after certification.",
    "AST08": "Static rules plus context-aware severity, binary string extraction, bytecode header analysis and an optional AI review (--deep) whose claims are verified against the files.",
    "AST09": "Certificates with expiry and suppressions on record form an auditable inventory.",
    "AST10": "One certificate format across Agent Skills, Claude plugins, Vercel skills and MCP configs.",
}

_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def owasp_for(rule_id: str) -> tuple[str, ...]:
    return RULE_STANDARDS.get(rule_id, ((), ()))[0]


def cwe_for(rule_id: str) -> tuple[str, ...]:
    return RULE_STANDARDS.get(rule_id, ((), ()))[1]


def standards_for(rule_id: str) -> dict[str, list[str]]:
    """``{"owasp_ast": [...], "cwe": [...]}`` (empty lists when unmapped)."""
    owasp, cwe = RULE_STANDARDS.get(rule_id, ((), ()))
    return {"owasp_ast": list(owasp), "cwe": list(cwe)}


def security_severity(severity: Severity) -> str:
    """GitHub code scanning's numeric ``security-severity`` (0.0-10.0)."""
    return _SECURITY_SEVERITY[severity]


def owasp_counts(findings) -> dict[str, int]:
    """Findings per OWASP AST id, in AST order (unmapped findings skipped)."""
    counts: dict[str, int] = {}
    for f in findings:
        for ast in owasp_for(f.rule_id):
            counts[ast] = counts.get(ast, 0) + 1
    return {ast: counts[ast] for ast in OWASP_AST if ast in counts}
