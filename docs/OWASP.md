# OWASP Agentic Skills Top 10 coverage

The [OWASP Agentic Skills Top 10](https://owasp.github.io/www-project-agentic-skills-top-10/) (AST10, 2026 edition) lists the ten main risks of AI agent skills. This page shows how SkillAttest addresses each one: through a scanner rule, a product feature, or both.

Every finding carries its OWASP and CWE ids:

- **JSON** (`scan --json`, `check --json`): `owasp_ast` and `cwe` fields on each finding.
- **SARIF**: rule tags such as `OWASP-AST01: Malicious Skills` and `external/cwe/cwe-494`, plus a `security-severity` score so GitHub code scanning ranks alerts correctly.
- **Markdown report**: one line counting findings per OWASP risk.
- **CLI**: `skillattest rules` lists every rule with its mapping; `skillattest rules --owasp` prints this table.

| Risk | What SkillAttest does | Rules |
| --- | --- | --- |
| **AST01 Malicious Skills** | Detects prompt injection, exfiltration and concealment instructions, remote code execution, credential harvesting, persistence, obfuscation and hidden Unicode. Reports skills whose behaviour contradicts their own description and text written to sway AI reviewers. Signed certificates bind a scan to the exact content (SHA-256 tree digest). | ST-SEC-001 to 012, 021, 028, 029 |
| **AST02 Supply Chain Compromise** | Flags piped installers, unexpected binaries, bytecode that shadows its source (the "PyCache trap"), and typosquatted MCP packages. Keyless (Sigstore) or Ed25519 signatures prove who certified which bytes. | ST-SEC-007, 018, 020, 024 |
| **AST03 Over-Privileged Skills** | Reports broad `allowed-tools`, `sudo`, network-capable scripts, hooks that approve tool calls themselves, and settings that allow every shell command. Every scan and certificate records a plain-language capability label (what the skill can do) for least-privilege review. | ST-SEC-008, 013, 014, 020, 023, 025, 026 |
| **AST04 Insecure Metadata** | Validates manifests of every supported format and flags placeholder or misleading descriptions, and descriptions that promise "offline" or "read-only" while the scripts disagree. | ST-SEC-015, 016, 028 |
| **AST05 Untrusted External Instructions** | Reports skills that make a web page the agent's instructions, rated higher for paste sites, shorteners and raw IPs and lower for URLs pinned to a commit. | ST-SEC-027 |
| **AST06 Weak Isolation** | Functional tests run in a network-isolated sandbox (Linux namespaces or Docker). Flags symlinks that escape the skill, persistence tampering, hooks and permission-bypass settings. | ST-SEC-009, 017, 025, 026 |
| **AST07 Update Drift** | `skillattest verify` fails as soon as one byte changes after certification. Flags hooks that run the newest unpinned package release and remote instructions that can change later. | ST-SEC-025, 027 |
| **AST08 Poor Scanning** | Whole-file matching (injections hard-wrapped across lines), context-aware severity, binary string extraction, bytecode header analysis, and an optional AI review (`--deep`) whose every claim is checked against the files. Text aimed at the reviewer is itself reported. | ST-SEC-011, 012, 018, 021, 024, 029 |
| **AST09 No Governance** | Certificates with expiry, rule-pack version and every waiver on record form an auditable inventory; `verify --strict` rejects waived findings. | (product feature) |
| **AST10 Cross-Platform Reuse** | One certificate format across Agent Skills, Claude Code plugins, Vercel skills and MCP configurations. | (product feature) |

Coverage is a starting point, not a guarantee. A static scanner cannot prove a skill is safe: OWASP AST08 itself recommends combining several detection methods.
