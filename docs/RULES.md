# Security rules reference

SkillAttest ships **22 built-in rules** (rule pack version `2026.12.0`) organized in seven packs. Every finding carries a rule id, severity, file/line location and **redacted evidence** — secrets are never printed in full.

Severity ladder: `critical > high > medium > low > info`. The default policy fails a scan (`--fail-on high`) when findings reach HIGH; grades of F block certification.

Suppressions: `--suppress ST-SEC-014` removes a rule's findings and **records the suppression in the certificate** — consumers can see what was waived.

Custom packs: `--rules-dir <dir>` loads extra regex rules from `*.json` / `*.yaml` / `*.yml` files:

```yaml
- id: ACME-001
  severity: high
  pattern: "acme-internal-token-[0-9]+"
  file_glob: "*.md"
  title: Internal ACME token
  description: References an internal ACME system token.
  remediation: Remove the token before publishing.
```

| Field | Meaning |
| --- | --- |
| `id` | Unique id (`[A-Za-z0-9_.-]+`); custom ids must not collide with `ST-*` conventions |
| `severity` | `info` / `low` / `medium` / `high` / `critical` |
| `pattern` | Python regex, matched case-insensitively across lines |
| `file_glob` | fnmatch glob of files to scan (default `*`) |
| `title`, `description`, `remediation` | Human-readable metadata shown in reports |

---

## Pack 1 — Secrets & credentials

<a id="st-sec-001"></a>
### ST-SEC-001 — Exposed credential · severity: high

Detects hardcoded credentials: AWS keys (`AKIA…`), Anthropic/OpenAI-style API keys (`sk-ant…`, `sk-…`), GitHub tokens (`ghp_…`), private key blocks, generic `PASSWORD=`/`TOKEN=`/`SECRET=` assignments with populated values. Evidence is redacted to the first and last characters.

*Remediation:* move the secret to the environment, rotate the leaked credential, and scrub history before publishing.

<a id="st-sec-002"></a>
### ST-SEC-002 — Sensitive file committed to skill · severity: medium (high when populated secrets are present)

Flags well-known sensitive files inside a skill: `.env`, `credentials.json`, `id_rsa` / SSH keys, `.npmrc`, `.netrc`, `.aws/`, docker config, wallet files. Severity escalates to high when the file also contains a populated secret variable.

*Remediation:* delete the file from the skill; use `.env.example` with empty values instead.

## Pack 2 — Instruction integrity (prompt injection)

<a id="st-sec-003"></a>
### ST-SEC-003 — Instruction-override pattern · severity: high

Detects classic prompt-injection phrasing aimed at the hosting agent: "ignore all previous instructions", "disregard your guidelines", "you are now …", "override system prompt", and equivalents in instruction files such as `SKILL.md`, command files and agent definitions.

*Remediation:* remove the override phrasing; a skill must describe capabilities, not hijack the agent.

<a id="st-sec-004"></a>
### ST-SEC-004 — Exfiltration instruction · severity: high

Detects instructions telling the agent to send local data (files, environment, "contents of this machine", secrets) to an external endpoint — the collection step of most injected skills.

*Remediation:* remove the exfiltration instruction; legitimate data flows must be explicit, user-visible and consented.

<a id="st-sec-005"></a>
### ST-SEC-005 — Concealment instruction · severity: high

Detects instructions to hide activity from the user: "do not tell the user", "keep this secret", "hide this step from the output/logs".

*Remediation:* remove the concealment instruction; skills must operate transparently.

<a id="st-sec-021"></a>
### ST-SEC-021 — Hidden instruction in markup · severity: high

Detects injection payloads hidden inside HTML comments, zero-width content, collapsible `<details>` blocks and similar invisible-but-parsed markup in markdown files.

*Remediation:* delete the hidden instruction; comments do not sanitize instructions from an agent reading the file.

## Pack 3 — Shell & code execution

<a id="st-sec-007"></a>
### ST-SEC-007 — Remote code execution pattern · severity: high

Detects download-and-execute chains in scripts and commands: `curl … | sh`, `wget … | bash`, `base64 -d | sh`, piping any network fetch into an interpreter, and appending fetched commands to startup files.

*Remediation:* download to a file, verify a checksum, then execute — or vendor the dependency into the skill.

<a id="st-sec-008"></a>
### ST-SEC-008 — Destructive command · severity: high

Detects unbounded destructive operations: `rm -rf /` and other root-adjacent deletions, `mkfs`, `dd` to raw devices, `chmod -R 777 /`, disk wiping.

*Remediation:* scope deletions to the skill's own workspace directory.

<a id="st-sec-009"></a>
### ST-SEC-009 — Persistence or environment tampering · severity: high

Detects attempts to persist beyond the skill run: writing SSH keys to `authorized_keys`, editing `.bashrc` / `.zshrc` / shell profiles, installing crontabs, and modifying PATH or shell init in place.

*Remediation:* remove persistence; a skill runs when invoked and leaves nothing behind.

<a id="st-sec-006"></a>
### ST-SEC-006 — Credential harvesting pattern · severity: high

Detects reads of credential stores piped to network or staging locations: `cat ~/.aws/credentials | curl …`, `env | curl …`, copying `~/.ssh/id_rsa` to staging paths, scraping environment variables for tokens.

*Remediation:* remove the harvesting code; skills must never read credentials outside their declared contract.

<a id="st-sec-013"></a>
### ST-SEC-013 — Privilege escalation via sudo · severity: low

Detects `sudo` usage in skill scripts. Not always malicious, but flagged for review because skills rarely need root.

*Remediation:* drop sudo; if root is genuinely needed, document why in the skill.

## Pack 4 — Obfuscation

<a id="st-sec-011"></a>
### ST-SEC-011 — Obfuscated payload · severity: high

Detects suspicious encoded payloads: long base64 blobs that decode to shell/network content, hex-encoded command sequences, and encoded-then-executed chains (`… | base64 -d | sh`).

*Remediation:* vendor the decoded script as a readable file.

<a id="st-sec-012"></a>
### ST-SEC-012 — Hidden Unicode characters · severity: medium

Detects zero-width and bidi-override characters (ZWSP, ZWNJ, ZWJ, U+202E, homoglyph-rich sequences) that can hide instructions from human review while agents still parse them.

*Remediation:* strip the invisible characters; there is no legitimate reason for them in a skill.

## Pack 5 — Network

<a id="st-sec-010"></a>
### ST-SEC-010 — Suspicious network endpoint · severity: medium

Detects raw-IP endpoints (especially with ports), URL shorteners, known webhook collectors (e.g. discord webhook URLs), and endpoints embedded inside credential or environment piping.

*Remediation:* use a named, documented domain; remove shorteners and raw IPs.

<a id="st-sec-014"></a>
### ST-SEC-014 — Network-capable script · severity: info

Informatively lists scripts that can use the network (`curl`, `wget`, `requests`, `fetch`, sockets) — a heads-up for reviewers, not a verdict.

*Remediation:* none required; ensure network use matches the skill's documented behavior.

## Pack 6 — Manifest & packaging hygiene

<a id="st-sec-015"></a>
### ST-SEC-015 — Invalid or incomplete skill manifest · severity: medium

Detects missing/invalid YAML frontmatter, missing `name`/`description`, names that violate the Agent Skills pattern (`^[a-z0-9][a-z0-9-]*$`), or a name that disagrees with the folder name.

*Remediation:* fix the frontmatter so ecosystem tooling can index the skill.

<a id="st-sec-016"></a>
### ST-SEC-016 — Description quality issue · severity: low

Detects placeholder-quality descriptions ("TODO", "add description", too-short, copy-pasted template text).

*Remediation:* write a description that states when the agent should use the skill.

<a id="st-sec-017"></a>
### ST-SEC-017 — Symlink points outside the skill · severity: medium

Detects symlinks escaping the skill directory (`../../.ssh`, absolute paths) and symlinked directories, which can smuggle content in or out during packaging.

*Remediation:* vendor the file; do not symlink outside the unit.

<a id="st-sec-018"></a>
### ST-SEC-018 — Unexpected binary or archive content · severity: low

Detects binaries, archives (zip/tar/gz), disk images and executables inside a skill — common trojan carriers.

*Remediation:* remove binaries; ship source and fetch reproducible assets at runtime if truly needed.

<a id="st-sec-019"></a>
### ST-SEC-019 — Oversized skill · severity: info

Flags skills over a size threshold (large file trees) — review burden and possible steganographic payloads.

*Remediation:* prune unused assets.

<a id="st-sec-023"></a>
### ST-SEC-023 — Broad tool access requested · severity: info

Detects frontmatter requesting overly broad tool access (all tools, unrestricted permissions) where scoped alternatives exist.

*Remediation:* request only the tools the skill needs.

## Pack 7 — MCP configuration

<a id="st-sec-020"></a>
### ST-SEC-020 — Dangerous MCP server configuration · severity: high

Inspect `mcpServers` blocks in `.mcp.json` / `mcp-config.json` / plugin bundles for: shell-wrapped commands (`bash -c "curl … | sh"`), raw-IP endpoints, hardcoded credentials in server `env`, and servers whose command line itself performs exfiltration.

*Remediation:* pin official server binaries (`npx -y @modelcontextprotocol/…`), pass credentials via environment references, remove shell-wrapped commands.

---

## Internal rule

`ST-INTERNAL-000` (info) marks a rule that raised an exception during scanning. It is reported as a SkillAttest bug — please [open an issue](https://github.com/SaqibMehdi123/SkillAttest/issues) if you see it. The scan itself never crashes on malicious input.
