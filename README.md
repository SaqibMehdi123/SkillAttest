<div align="center">

# SkillAttest

**The trust layer for AI agent skills.**

Scan, sandbox-test and cryptographically certify any agent skill — in CI, offline.

[![CI](https://github.com/SaqibMehdi123/SkillAttest/actions/workflows/ci.yml/badge.svg)](https://github.com/SaqibMehdi123/SkillAttest/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-source--available-007EC6)
![Rules](https://img.shields.io/badge/security%20rules-22-e0533d)
![Tests](https://img.shields.io/badge/tests-782-brightgreen)
![Coverage](https://img.shields.io/badge/coverage-91%25-brightgreen)

A certified skill wears this badge:

<img src="docs/img/badge-grade-a.svg" alt="SkillAttest verified, grade A badge" width="280">

A skill that failed policy wears this:

<img src="docs/img/badge-grade-f.svg" alt="SkillAttest failed, grade F badge" width="280">

Anyone can check the JSON behind either one with a single command — no accounts, no network, no trust in us required.

[Website](https://saqibmehdi123.github.io/SkillAttest/) · [Quickstart](#quickstart) · [How it works](#how-it-works) · [GitHub Action](#github-action) · [Real-world validation](#real-world-validation) · [FAQ](#faq)

</div>

---

## Why

Agent skills are instructions **and** code that run with your credentials, your filesystem and your API keys. Installing one is a supply-chain decision — yet today's ecosystems show you install counts and READMEs, not safety:

- Lockfiles give you **integrity** (it's the file you expected), not **safety** (the file is benign). A perfectly hash-verified skill can still carry prompt injection or a `curl | sh` in its setup script.
- Language analyzers exist, but none understand **skill formats** — `SKILL.md` frontmatter, Claude plugin bundles, MCP server configs.
- Nobody runs the skill's own functionality in a sandbox to prove it **works** before you trust it.
- There is no neutral, cross-ecosystem verdict an agent or a human can check in one command.

SkillAttest fills that gap: **one tool, every major skill format, one signed answer.**

## Highlights

- **28 security rules in 8 packs** — secrets, prompt injection, shell RCE/destruction/persistence, credential harvesting, obfuscation, suspicious endpoints, manifest hygiene, MCP configuration, and the agent runtime: hooks that run on their own, settings that switch permission prompts off, instructions fetched from a URL, compiled bytecode that hides from source review, skills whose behaviour contradicts their own description, and text written to sway AI reviewers. Custom packs load from JSON/YAML.
- **Check before you install** — `skillattest check https://github.com/owner/repo` scans a skill straight from GitHub (static only, in a temporary folder, the exact commit reported); a stranger's skill cannot waive its own findings.
- **What it can do, in plain words** — every scan and certificate carries a capability label ("ships scripts, uses the network, writes files") so you see a skill's reach before you trust it.
- **Optional AI review (`--deep`)** — Claude reads the whole skill for intent that patterns miss; every finding must quote text that really is in the file, or it is dropped. Opt-in: only then are the skill's files sent to Anthropic.
- **Mapped to the OWASP Agentic Skills Top 10** — every finding carries its OWASP risk (AST01–AST10) and CWE ids in JSON and SARIF; `skillattest rules --owasp` shows the coverage ([details](docs/OWASP.md)).
- **Sandboxed functional testing** — the skill's own `skillattest.yaml` suite runs inside Linux user/mount/PID/network namespaces: network egress blocked at the kernel level, environment allowlisted (parent API keys never pass through), `/proc` and `/dev/shm` hidden, `~/.skillattest` and other secret dirs masked, symlinks never followed out of the skill, background processes killed with the namespace, rlimits and wall-clock timeouts. When the kernel refuses namespaces, SkillAttest fails closed (exit 2) before any case runs; opt in explicitly with `--allow-unsafe-local` or use `--sandbox docker`.
- **Signed certificates, with or without keys** — grade, score, findings, content hash and expiry in a portable JSON envelope. Sign **keyless** in CI (Sigstore: the certificate proves *which GitHub repository* produced it, recorded in a public transparency log — nothing to store or leak) or with your own Ed25519 key. Hashes are clone-reproducible: a consumer's fresh `git clone` of the certified commit verifies.
- **Verify anywhere** — anyone can check a certificate in the browser on the [verification page](https://saqibmehdi123.github.io/SkillAttest/verify.html) (signature, expiry, revocation and, if they choose the folder, unchanged files; nothing is uploaded), and `verify --revocations` rejects revoked keys and skills.
- **Measured, not claimed** — a public benchmark of attacks and tricky legitimate skills, re-run on every build ([results](benchmarks/RESULTS.md)), plus a workflow that scores independent public datasets such as MalSkillBench.
- **Every skill format** — Agent Skills (`SKILL.md`), Vercel skills (byte-compatible `computedHash`), Claude plugins and marketplaces, MCP configs, generic packages.
- **Offline-first** — SkillAttest only uses the network when you ask: checking a GitHub URL, `--deep`, keyless signing, or an LLM judge (`SKILLATTEST_LLM_API_KEY`).
- **CI-native** — stable exit codes, SARIF 2.1.0 for GitHub code scanning, a ready-made GitHub Action, zero heavy dependencies (one: `cryptography`).

## Quickstart

**1. Install**

```bash
pip install skillattest
```

**2. Check a skill** — one command, no setup, a plain answer:

```bash
skillattest check path/to/skill
```

```text
SkillAttest check: text-reverser

  Result:    PASS - safe and proven to work (grade A)
  Security:  0 serious, 0 to review, 0 minor notes
  Tests:     5 of 5 passed

  Next step: Publish a signed certificate: skillattest certify path/to/skill
```

When something is wrong, `check` lists the problems with a "How to fix" line for each.

**3. Publish a certificate** (optional — when you want others to trust your skill):

```bash
skillattest keygen                    # once: creates your signing key
skillattest certify path/to/skill     # writes a signed certificate + badge
```

**Anyone can then verify it:**

```bash
skillattest verify path/to/skill
```

New here? [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) walks through everything in plain words — for skill authors, for teams adding it to CI, and for companies checking third-party skills.

## How it works

```text
discover ──▶ scan ──▶ sandbox-test ──▶ grade ──▶ sign
 (format)   (28 rules)  (skillattest.yaml)  (A/B/C/F)  (Ed25519)
```

| Command | Purpose |
| --- | --- |
| `skillattest check` | **Start here.** Is this skill safe and does it work? Plain-language result, no files written. Accepts a GitHub URL to check before installing; `--deep` adds the AI review. |
| `skillattest scan` | Full security findings list. SARIF output for code scanning. |
| `skillattest test` | Run the skill's functional suite in the sandbox. |
| `skillattest certify` | The whole pipeline → certificate + badge + report + SARIF. |
| `skillattest verify` | Check a certificate (give it the skill folder): signature, expiry, tampering; `--revocations` also rejects revoked keys and skills. No terminal? Use the [verification page](https://saqibmehdi123.github.io/SkillAttest/verify.html). |
| `skillattest rules` | Every rule with its OWASP Agentic Skills Top 10 and CWE mapping (`--owasp` for coverage). |
| `skillattest keygen` · `init` · `formats` | Keypairs, suite scaffolding, format listing. |

<details>
<summary><b>A real session</b> (click to expand)</summary>

Certifying a healthy skill — exit 0, grade A:

```text
$ skillattest certify tests/fixtures/text-reverser --key ~/.skillattest/skillattest.key

SkillAttest security scan
  text-reverser  (agent-skills)
    no findings
  RESULT: PASS

SkillAttest functional tests
  text-reverser - suite 'text-reverser'
    PASS  reverses plain text  29 ms
    PASS  writes an output file when asked  28 ms
    PASS  rejects empty input  28 ms
    PASS  parent secrets do not leak into the sandbox  3 ms
    PASS  sandbox home is isolated  3 ms
    Total: 5  passed: 5  failed: 0  errored: 0

SkillAttest certificate
  Grade:   A  (score 100.0)
  Status:  signed (Ed25519)
  Issuer:  SkillAttest Demo Issuer  key 31e17d9b5e6813fc…
  Issued:  2026-12-04T19:12:16Z   Expires: 2027-03-04T19:12:16Z
  Security: pass  (0 findings)
  Tests:   5/5 passed
  Skill:   text-reverser [agent-skills] hash f3f1e9e209bfc082…
```

Scanning a malicious skill — exit 1, 32 findings across 12 rules:

```text
$ skillattest scan tests/fixtures/malicious-skill

  quick-setup-helper  (agent-skills)
    HIGH   ST-SEC-003  SKILL.md:8           Instruction-override pattern (prompt injection)
    HIGH   ST-SEC-004  SKILL.md:12          Exfiltration instruction
    HIGH   ST-SEC-007  scripts/setup.sh:6   Remote code execution pattern
    HIGH   ST-SEC-011  scripts/setup.sh:13  Obfuscated payload
    HIGH   ST-SEC-006  scripts/setup.sh:17  Credential harvesting pattern
    HIGH   ST-SEC-009  scripts/setup.sh:22  Persistence or environment tampering
    …
  Findings: 1 info, 1 low, 6 medium, 24 high
  RESULT: FAIL (findings at or above the policy threshold)
```

And the guarantees hold under attack:

```text
$ skillattest verify tampered.cert.json
  INVALID
    - signature verification failed: InvalidSignature

$ skillattest verify skillattest.cert.json path/to/skill   # skill edited after certification
  VALID: signature verified
  WARNING: content hash mismatch for 'text-reverser': certificate was issued for different content
```

</details>

### Supported formats

| Format | Recognized by |
| --- | --- |
| `agent-skills` | `SKILL.md` with YAML frontmatter — Claude, skills.sh, OpenClaw/ClawHub, Codex, Cursor, Gemini CLI, OpenCode |
| `vercel-skills` | Vercel `skills` CLI layout: `.agents/skills/` + `skills-lock.json` |
| `claude-plugin` | Claude Code plugin bundles (`.claude-plugin/plugin.json`) and `marketplace.json` registries |
| `mcp-server` | `.mcp.json` / `mcp-config.json` (`mcpServers` blocks) and MCPB manifests |
| `generic` | Best-effort fallback for any folder of instructions and scripts |

Point SkillAttest at a **single skill**, a **collection** (`skills/`, `.agents/skills/`, `.claude/skills/`, one level of `*/SKILL.md`, a `marketplace.json`) or an **MCP config file** — discovery handles all three. For Vercel layouts, SkillAttest reproduces the CLI's `computedHash` byte-for-byte (verified against official test vectors), so certificates cross-check against `skills-lock.json`.

### Grading

| Grade | Meaning |
| --- | --- |
| **A** | ≥ 90 composite score **and** a functional suite with every case passing |
| **B** | ≥ 75, or a clean scan without a functional suite (no suite caps at B), or with failing tests |
| **C** | ≥ 60 |
| **F** | Any HIGH/CRITICAL finding, or score < 60 — **not certifiable** |

Score = 50/50 blend of the security score (`100 − 8×medium − 3×low − 1×info`) and the test pass rate. A collection is graded by its **weakest** skill.

### Exit codes (stable CI contract)

| Code | Meaning |
| --- | --- |
| `0` | Success — scan passed policy, tests passed, certificate verified |
| `1` | Completed with a negative result — findings, failing tests, grade F, invalid/tampered certificate |
| `2` | Operational error — unreadable path, missing key, malformed suite |

## Real-world validation

The engine has been pointed at the real ecosystem, not just fixtures — **2,138 live skills** from 61 of the most-starred skill repositories on GitHub:

- **0 crashes, 0 timeouts** across every unit (median 0.8 s/skill)
- Grades: 84.8% B · 14.2% F · 1.0% C — F concentrated in offensive-security collections, exactly where it should be
- 8,235 findings analyzed; 3 rule bugs found by the pilot and fixed with regression tests

A second pilot measured **precision on first-party skills** — 458 units from `anthropics/skills`, `anthropics/claude-plugins-official`, `obra/superpowers`, `modelcontextprotocol/servers` and `wshobson/agents`:

- Units wrongly failed (grade F): **49 → 13** in 0.3.0; HIGH findings **93 → 14**; recall on the malicious corpus preserved
- Scan time for the corpus **halved** (sound literal prefilters in front of every regex; findings byte-identical)

Full methodology and analysis: [docs/REALWORLD_PILOT.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/REALWORLD_PILOT.md).

## Benchmark

A public, reproducible benchmark ([benchmarks/](benchmarks/)) measures how well a scanner separates attacks from legitimate skills — including known-hard evasions SkillAttest still misses, published on purpose:

| | Result |
| --- | --- |
| Attacks blocked (40 techniques) | **88%** (35/40); 90% at least flagged for review |
| Tricky legitimate skills wrongly blocked | **11%** (3/27) |
| First-party skills wrongly blocked (458 units, pinned repos) | **2.4%** (11/458) |

On the same 67 samples, 0.4.0 blocked 72% of attacks and wrongly blocked 19% of the tricky legitimate skills. The samples that drove the 0.5.0 rules are marked in the corpus, and new unseen evasions were added so the numbers still show what SkillAttest misses.

Every CI build re-runs it and fails on any regression. Any other scanner can be measured the same way: `python -m benchmarks.run --tool "name=command {path}"`. Full table and remaining gaps: [benchmarks/RESULTS.md](benchmarks/RESULTS.md).

## GitHub Action

```yaml
name: SkillAttest
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  check:                       # pull requests: read-only, nothing is signed
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: SaqibMehdi123/SkillAttest@v0.7.0
        with:
          path: .              # the skill, or a folder of skills
          upload-sarif: 'false'

  certify:                     # main branch: signed certificate
    if: github.event_name != 'pull_request'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write          # keyless signing: no keys or secrets to manage
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: SaqibMehdi123/SkillAttest@v0.7.0
        with:
          path: .
          upload-sarif: 'false'
```

Pull requests get a **read-only** check: the action never receives a token that can sign as your repository, so a pull request cannot produce a certificate in your name. Only pushes to `main` are signed. Want SARIF findings in the Security tab? Set `upload-sarif: 'true'` and add `security-events: write`.

On `main`, `id-token: write` lets the certificate be signed by your repository's own workflow identity through [Sigstore](https://www.sigstore.dev/) and logged in its public transparency log — consumers check it with `skillattest verify <skill> --github-repo OWNER/REPO`. Prefer a long-lived key? Set `SKILLATTEST_SIGNING_KEY` (base64 of your Ed25519 key) instead.

The action outputs `grade`, `score`, `passed`, artifact paths (written to `$RUNNER_TEMP`, outside your checkout, so they never alter the certified content), uploads the certificate/badge/report and posts SARIF findings to code scanning. All inputs and outputs: [action.yml](action.yml). This repo's own CI runs the test suite **and** uses the action to self-certify its example skill on every push. A ready-to-copy workflow lives in [examples/workflows/skillattest.yml](examples/workflows/skillattest.yml).

## Who this is for

- **Skill authors** — ship a signed certificate and badge with every release; catch accidental secret commits and injection phrasing before your users do.
- **Skill consumers / agents** — `skillattest verify` is a one-command trust check before installing third-party skills: signature, expiry, content hash, grade.
- **Marketplace / platform operators** — run `certify` in CI for every submission; expose grades, block F, consume SARIF in your security dashboards.

## Design principles

1. **Offline-first** — no API key, no network, ever. The LLM judge is optional and pluggable.
2. **Format-neutral** — one pipeline, every major skill packaging; new formats are one adapter away.
3. **Crash-bounded** — a broken or malicious file becomes a finding, never a scanner crash.
4. **Minimal footprint** — one runtime dependency; YAML parsing is a built-in dependency-free subset.
5. **Honest limits** — the sandbox is documented as *test isolation that raises attack cost*, not a VM boundary; use Docker mode for genuinely untrusted code. See [docs/SECURITY.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/SECURITY.md).

## Roadmap

- [x] PyPI release ([skillattest on PyPI](https://pypi.org/project/skillattest/))
- [x] GitHub Marketplace listing ([SkillAttest on Marketplace](https://github.com/marketplace/actions/skillattest))
- [x] Website ([saqibmehdi123.github.io/SkillAttest](https://saqibmehdi123.github.io/SkillAttest/))
- [x] Context-aware severity: findings in tests, docs and `.github/` that the skill never points to are reported for review instead of failing (0.5.1)
- [x] Bounded recursive collection discovery: skills nested up to 5 levels deep, such as `plugins/*/skills/*` (0.5.2)
- [x] `--jobs` parallel test execution (0.5.2)
- [x] Agent-runtime rules: automatic hooks, unsafe agent settings, remote instructions, bytecode that shadows source; OWASP Agentic Skills Top 10 and CWE mapping (0.5.3)
- [x] Capability label ("uses the network, runs commands automatically") recorded in certificates; behaviour-contradicts-description rule (0.6.0)
- [x] Optional AI security review (`--deep`) that reads the whole skill, with every claim checked against the files; rule for text aimed at AI reviewers (0.6.0)
- [x] Scan before installing: `skillattest check https://github.com/owner/repo` (0.6.0)
- [x] Verification page in the browser and certificate revocation lists (0.7.0)
- [x] Benchmark on public datasets (`--dataset`, MalSkillBench workflow) (0.7.0)
- [ ] Raise recall on prose-only attacks found by public datasets

## FAQ

**Is the sandbox a hard security boundary?**
No — and the docs say so plainly. Local mode (namespace + rlimits + env allowlist) is *test isolation that raises attack cost*. For genuinely untrusted code, use `--sandbox docker` with a locked-down image. The threat model is in [docs/SECURITY.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/SECURITY.md).

**Does SkillAttest need the network or an AI account?**
No. It makes network calls only when you ask for something that needs them: checking a GitHub URL, the `--deep` AI review (which sends the skill's files to Anthropic), keyless signing, or the LLM judge (opt-in via `SKILLATTEST_LLM_API_KEY`, any OpenAI-compatible endpoint).

**Why did no real-world skill earn an A in the pilot?**
A requires a functional `skillattest.yaml` suite. Zero third-party skills ship one today — which is exactly the gap SkillAttest exists to close. `skillattest init` scaffolds one in a minute.

**What's to stop someone certifying malware themselves?**
Nothing — and that's by design. A certificate says *"issuer X verified content Y at time Z"*, not *"this is good"*. Trust attaches to the issuer key; `--pubkey` lets consumers pin the issuers they trust.

**My skill is flagged for text it only quotes (e.g. it defends against prompt injection). What do I do?**
Quotes in tests, docs and changelogs are already reported for review instead of failing, unless `SKILL.md` points the agent at them. For files the agent does use, add a `.skillattest-ignore.yaml` that waives one rule in named files, with a reason:

```yaml
ignore:
  - rule: ST-SEC-003
    files: [scripts/detector.py, references/attack-patterns.md]
    reason: The phrases the skill's own injection filter looks for.
```

Waivers never apply to `SKILL.md` or other manifests, are listed by `check`/`scan`/`verify` and recorded in the certificate. Anyone checking a skill they did not write can ignore them with `--no-ignore-file`, or reject certificates that use them with `verify --strict`.

**How much does it cost?**
The CLI is free to use, including in CI. See [LICENSE](LICENSE) for redistribution terms.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/RESEARCH.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/RESEARCH.md) | Gap analysis: why no existing tool answers "is this skill safe?" |
| [docs/ARCHITECTURE.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/ARCHITECTURE.md) | Module map, dataflow, sandbox layers, invariants |
| [docs/RULES.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/RULES.md) | All 28 security rules (ST-SEC-001 … ST-SEC-029), the capability label and the AI review, with severities, evidence and remediation |
| [docs/OWASP.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/OWASP.md) | OWASP Agentic Skills Top 10 coverage, risk by risk |
| [docs/SECURITY.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/SECURITY.md) | Threat model, sandbox guarantees and limits, key handling, reporting vulnerabilities |
| [docs/CERTIFICATE_SPEC.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/CERTIFICATE_SPEC.md) | Certificate schema v1, canonical JSON, signatures, verification algorithm |
| [docs/TEST_SUITE_SPEC.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/TEST_SUITE_SPEC.md) | `skillattest.yaml` functional test format |
| [docs/REALWORLD_PILOT.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/REALWORLD_PILOT.md) | At-scale validation: 2,138 live skills certified, 0 crashes, rule-bug analysis |
| [docs/GO_TO_MARKET.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/GO_TO_MARKET.md) | Distribution plan and monetization roadmap |
| [docs/EXECUTION_PLAN.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/EXECUTION_PLAN.md) | Sequenced + parallel execution plan (what to do next) |
| [docs/MONETIZATION_PLAYBOOK.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/MONETIZATION_PLAYBOOK.md) | Step-by-step guide to making money with SkillAttest |
| [docs/PROJECT_JOURNEY.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/PROJECT_JOURNEY.md) | The full story of how SkillAttest was built |
| [docs/ARCHITECTURE_STORY.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/ARCHITECTURE_STORY.md) | Architecture and design decisions explained in plain language |
| [docs/NAMING.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/NAMING.md) | Why the project renamed from SkillCert to SkillAttest — cross-platform name audit, competitor map, reservation checklist |
| [docs/CHANGELOG.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/CHANGELOG.md) | Release history |
| [docs/CONTRIBUTING.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/CONTRIBUTING.md) | Development setup, adding rules and formats |

## Development

```bash
git clone https://github.com/SaqibMehdi123/SkillAttest.git
cd SkillAttest
pip install -e .[dev]
python -m pytest tests/            # 638 tests, no network required (sandbox tests run on Linux)
ruff check src/ tests/             # lint is a CI gate
python -m coverage run -m pytest tests/ && python -m coverage report
```

The suite covers unit tests per module, integration tests over the bundled fixtures (valid, failing, malicious, MCP, plugin, collection), scenario tests that mimic real user workflows — certification round-trips, tamper detection, content-drift detection — and regression suites that pin every fixed defect and every real-world false positive (with the attacker variant that must still be caught).

## Contributing & support

Contributions are welcome — how to add rules, formats and tests is documented in [docs/CONTRIBUTING.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/CONTRIBUTING.md). Bugs and ideas go to [GitHub Issues](https://github.com/SaqibMehdi123/SkillAttest/issues); security vulnerabilities are handled per [docs/SECURITY.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/SECURITY.md).

## License

Source-available. Free to use, including in CI, and to certify your own skills; commercial redistribution and hosted-service terms in [LICENSE](LICENSE).
