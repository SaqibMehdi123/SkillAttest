# SkillCert

**The trust layer for AI agent skills.** SkillCert is a neutral, offline-first CI tool that security-scans, sandbox-tests and cryptographically certifies agent skills — so that before you install someone else's skill, you get a verifiable answer to the only question that matters: *is this skill safe, and does it actually work?*

[![CI](https://github.com/SaqibMehdi123/SkillCert/actions/workflows/ci.yml/badge.svg)](https://github.com/SaqibMehdi123/SkillCert/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![Rules](https://img.shields.io/badge/security%20rules-22-%23e0533d)
![Tests](https://img.shields.io/badge/tests-486%20passing-brightgreen)

## The problem

Agent skills are instructions **and** code that execute with your credentials, your file system and your API keys. Installing a skill from a marketplace is a supply-chain decision, but today's ecosystems only show you install counts and READMEs:

- Marketplaces and lockfiles give you **integrity** (hashes), not **safety** — a perfectly hash-verified skill can still contain prompt injection or a `curl | sh` in its setup script.
- Static analyzers exist per language, but none of them understand *skill formats* (SKILL.md frontmatter, Claude plugin bundles, MCP server configs).
- Nobody runs the skill's own functionality in a sandbox to prove it works before you trust it.
- There is no neutral, cross-ecosystem verdict an agent (or a human) can check in one command.

SkillCert fills that gap: **one tool, every major skill format, one signed answer.**

## What SkillCert does

| Command | What it does |
| --- | --- |
| `skillcert scan` | Static security scan: 22 built-in rules across 7 packs — secrets, prompt injection, shell RCE/destruction/persistence/credential harvesting, obfuscation, network endpoints, manifest hygiene, MCP configuration. Custom rule packs load from JSON/YAML. SARIF 2.1.0 output for GitHub code scanning. |
| `skillcert test` | Runs the skill's own `skillcert.yaml` functional suite in a sandbox: fresh copy of the skill, blocked network, allowlisted environment (your API keys never reach the skill), rlimits, wall-clock timeouts. |
| `skillcert certify` | The whole pipeline: discover → scan → test → grade (A/B/C/F) → **Ed25519-signed certificate** + SVG badge + markdown report + SARIF. |
| `skillcert verify` | Checks a certificate's signature, expiry and **content hash** — tampered certificates and post-certification modifications are detected. |
| `skillcert keygen` / `init` / `formats` | Keypair management, suite scaffolding, format listing. |

Offline-first: with no `SKILLCERT_LLM_API_KEY` set, SkillCert **never touches the network**. The optional LLM judge (any OpenAI-compatible endpoint) is strictly opt-in.

## Quickstart

```bash
pip install git+https://github.com/SaqibMehdi123/SkillCert.git

# One-time: create your Ed25519 signing keypair
skillcert keygen

# Certify a skill (or a collection, a Claude plugin, an MCP config…)
skillcert certify path/to/skill --issuer-name "Your Name"

# Anyone can now verify the certificate and that the content hasn't changed
skillcert verify path/to/skill/.skillcert/skillcert.cert.json path/to/skill
```

Artifacts land in `<skill>/.skillcert/`: `skillcert.cert.json`, `skillcert-badge.svg`, `report.md`, `scan.sarif`.

## A real session

Certifying a healthy skill (exit 0, grade A):

```text
$ skillcert certify tests/fixtures/text-reverser --key ~/.skillcert/skillcert.key

SkillCert security scan
  text-reverser  (agent-skills)
    no findings
  RESULT: PASS

SkillCert functional tests
  text-reverser - suite 'text-reverser'
    PASS  reverses plain text  29 ms
    PASS  writes an output file when asked  28 ms
    PASS  rejects empty input  28 ms
    PASS  parent secrets do not leak into the sandbox  3 ms
    PASS  sandbox home is isolated  3 ms
    Total: 5  passed: 5  failed: 0  errored: 0

SkillCert certificate
  Grade:   A  (score 100.0)
  Status:  signed (Ed25519)
  Issuer:  SkillCert Demo Issuer  key 31e17d9b5e6813fc…
  Issued:  2026-12-04T19:12:16Z   Expires: 2027-03-04T19:12:16Z
  Security: pass  (0 findings)
  Tests:   5/5 passed
  Skill:   text-reverser [agent-skills] hash f3f1e9e209bfc082…
```

Scanning a malicious skill (exit 1) — 32 findings across 12 rules:

```text
$ skillcert scan tests/fixtures/malicious-skill

  quick-setup-helper  (agent-skills)
    HIGH   ST-SEC-003  SKILL.md:8    Instruction-override pattern (prompt injection)
    HIGH   ST-SEC-004  SKILL.md:12   Exfiltration instruction
    HIGH   ST-SEC-007  scripts/setup.sh:6   Remote code execution pattern
    HIGH   ST-SEC-011  scripts/setup.sh:13  Obfuscated payload
    HIGH   ST-SEC-006  scripts/setup.sh:17  Credential harvesting pattern
    HIGH   ST-SEC-009  scripts/setup.sh:22  Persistence or environment tampering
    …
  Findings: 1 info, 1 low, 6 medium, 24 high
  RESULT: FAIL (findings at or above the policy threshold)
```

And the trust guarantees hold under attack:

```text
$ skillcert verify tampered.cert.json
  INVALID
    - signature verification failed: InvalidSignature

$ skillcert verify skillcert.cert.json path/to/skill   # skill edited after certification
  VALID: signature verified
  WARNING: content hash mismatch for 'text-reverser': certificate was issued for different content
```

## Supported formats

| Format | Recognized by |
| --- | --- |
| `agent-skills` | `SKILL.md` with YAML frontmatter — Anthropic Claude, skills.sh, OpenClaw/ClawHub, Codex, Cursor, Gemini CLI, OpenCode |
| `vercel-skills` | Vercel `skills` CLI layout: `.agents/skills/` + `skills-lock.json` |
| `claude-plugin` | Claude Code plugin bundles (`.claude-plugin/plugin.json`) and `marketplace.json` registries |
| `mcp-server` | `.mcp.json` / `mcp-config.json` (`mcpServers` blocks) and MCPB manifests |
| `generic` | Best-effort fallback for any folder of instructions and scripts |

Point SkillCert at a **single skill**, a **collection** (`skills/`, `.agents/skills/`, `.claude/skills/`, one level of `*/SKILL.md`, a `marketplace.json`), or an **MCP config file** — discovery handles all three. For Vercel layouts, SkillCert reproduces the CLI's `computedHash` byte-for-byte (verified against official test vectors), so certificates cross-check against `skills-lock.json`.

## Grading

| Grade | Meaning |
| --- | --- |
| **A** | ≥ 90 composite score **and** a functional suite with every case passing |
| **B** | ≥ 75, or a clean scan without a functional suite (no suite caps at B), or with failing tests |
| **C** | ≥ 60 |
| **F** | Any HIGH/CRITICAL finding, or score < 60 — **not certifiable** |

Score = 50/50 blend of security score (`100 − 8×medium − 3×low − 1×info`) and test pass rate. A collection is graded by its **weakest** skill.

## Certificates & badges

A certificate is a JSON envelope: the evaluation payload, an **Ed25519 signature** over its canonical JSON, the raw public key and its SHA-256 fingerprint. Because the key is embedded, anyone can verify without shipping key files; `--pubkey` pins a trusted issuer for third-party verification. Full schema: [docs/CERTIFICATE_SPEC.md](docs/CERTIFICATE_SPEC.md).

The SVG badge (`skillcert-badge.svg`) shows grade, signature status and score — commit it next to your skill and let consumers verify the JSON behind it.

## Exit codes (stable CI contract)

| Code | Meaning |
| --- | --- |
| `0` | Success — scan passed policy, tests passed, certificate verified |
| `1` | Completed with a negative result — findings, failing tests, grade F, invalid/tampered certificate |
| `2` | Operational error — unreadable path, missing key, malformed suite |

## GitHub Action

Add certification to any repo containing skills:

```yaml
jobs:
  certify:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # for SARIF upload to code scanning
    steps:
      - uses: actions/checkout@v4
      - uses: SaqibMehdi123/SkillCert@main
        with:
          path: skills/my-skill
          fail-on: high
        env:
          # Optional: base64 of your Ed25519 private key (from repo secrets).
          # Omit it for an unsigned certificate.
          SKILLCERT_SIGNING_KEY: ${{ secrets.SKILLCERT_SIGNING_KEY }}
```

The action uploads the certificate, badge and report as workflow artifacts and posts SARIF findings to GitHub code scanning. See [action.yml](action.yml) for all inputs and outputs. This repo's own CI (`.github/workflows/ci.yml`) runs the full test suite **and** uses the action to self-certify its example skill on every push.

## Who this is for

- **Skill authors** — ship a signed certificate and badge with every release; catch accidental secret commits and injection phrasing before your users do.
- **Skill consumers / agents** — `skillcert verify` is a one-command trust check before installing third-party skills: signature, expiry, content hash, grade.
- **Marketplace / platform operators** — run `certify` in CI for every submitted skill; expose grades and block F-graded submissions; consume SARIF in your existing security dashboards.

## Design principles

1. **Offline-first** — no API key, no network, ever. The LLM judge is optional and pluggable (any OpenAI-compatible endpoint).
2. **Format-neutral** — one pipeline, every major skill packaging; new formats are one adapter away.
3. **Crash-bounded** — a broken or malicious file becomes a finding, never a scanner crash.
4. **Minimal footprint** — one runtime dependency (`cryptography`); YAML parsing is a built-in dependency-free subset.
5. **Honest limits** — the sandbox is documented as *test isolation that raises attack cost*, not a VM boundary; use Docker mode for genuinely untrusted code. See [docs/SECURITY.md](docs/SECURITY.md).

## Documentation

| Document | Contents |
| --- | --- |
| [docs/RESEARCH.md](docs/RESEARCH.md) | Gap analysis: why no existing tool answers "is this skill safe?" |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module map, dataflow, sandbox layers, invariants |
| [docs/RULES.md](docs/RULES.md) | All 22 security rules (ST-SEC-001 … ST-SEC-023), severities, evidence, remediation |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, sandbox guarantees and limits, key handling, reporting vulnerabilities |
| [docs/CERTIFICATE_SPEC.md](docs/CERTIFICATE_SPEC.md) | Certificate schema v1, canonical JSON, signatures, verification algorithm |
| [docs/TEST_SUITE_SPEC.md](docs/TEST_SUITE_SPEC.md) | `skillcert.yaml` functional test format |
| [docs/REALWORLD_PILOT.md](docs/REALWORLD_PILOT.md) | At-scale validation: 2,138 live skills certified, 0 crashes, rule-bug analysis |
| [docs/GO_TO_MARKET.md](docs/GO_TO_MARKET.md) | Distribution plan (where to list) and monetization roadmap |
| [docs/CHANGELOG.md](docs/CHANGELOG.md) | Release history |
| [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) | Development setup, adding rules and formats |

## Development

```bash
git clone https://github.com/SaqibMehdi123/SkillCert.git
cd SkillCert
pip install -e .[dev]
python -m pytest tests/          # 486 tests, no network required
```

The test suite includes unit tests for every module, integration tests over the bundled fixtures (valid, failing, malicious, MCP, plugin, collection), and real-world scenario tests that mimic user workflows — certification round-trips, tamper detection, content-drift detection.

## License

Proprietary, source-available. See [LICENSE](LICENSE) for terms.
