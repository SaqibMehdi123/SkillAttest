# Changelog

All notable changes to SkillAttest are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.

## [Unreleased]

## [0.2.0] — 2026-12-05

### Changed — project renamed: SkillCert → SkillAttest (2026-12-05)

- PyPI refused to register `skillcert` — the name is already used/reserved by
  another party and can never be registered. A cross-platform availability
  audit (PyPI, npm, GitHub handles, direct-competitor scan, domains, Docker
  Hub — see `docs/NAMING.md`) found every close variant already occupied by
  active projects in the same space; `skillattest` was free on every platform
  checked, and "attestation" is the industry term (Sigstore / in-toto / SLSA)
  for the signed evidence this tool produces.
- Renamed: package and CLI `skillcert` → `skillattest`; config file
  `skillcert.yaml` → `skillattest.yaml`; output directory `.skillcert/` →
  `.skillattest/`; environment prefix `SKILLCERT_*` → `SKILLATTEST_*`;
  repository `SaqibMehdi123/SkillCert` → `SaqibMehdi123/SkillAttest`
  (old links redirect automatically).
- No external users existed at rename time, so the break is intentional and
  complete.

### Added — founder pack (2026-12-05)

- `docs/EXECUTION_PLAN.md` — sequenced + parallel-track plan for the next 90 days.
- `docs/MONETIZATION_PLAYBOOK.md` — stage-by-stage instructions for making money
  (sponsors → services → paid certification → SaaS → enterprise), with templates
  and revenue math.
- `docs/PROJECT_JOURNEY.md` — the story of the project from first question to
  today, in plain language.
- `docs/ARCHITECTURE_STORY.md` — the architecture and every major design
  decision explained with the reasoning behind it.
- README redesigned against open-source README research (Standard Readme spec,
  high-star project patterns): hero block, badge visuals, quickstart-first
  structure, collapsible session transcript, FAQ, roadmap, support section.

### Changed — engineering-quality pass (2026-12-05)

- Lint: added `ruff` configuration (E/W/F/I/UP/B/RUF/S/PLW) and fixed all 91
  findings — 83 auto-fixed (unused imports, import order, `__all__` sorting,
  quoted annotations), the rest fixed by hand with documented `noqa`
  justifications where the pattern is intentional (sandbox probe cache,
  operator-configured judge endpoint, Docker tmpfs spec).
- CI: pip dependency caching and a real coverage report on every run
  (90.9% branch coverage); Dependabot weekly updates for pip and GitHub Actions.
- Dev extras now include `coverage` and `ruff`; fixtures' helper scripts are
  executable; `rules/__init__.py` uses a normal `json` import.
- Corrected GO_TO_MARKET.md to describe the license accurately (source-available,
  not MIT-style).

### Fixed — precision bugs found by the 2,138-skill real-world pilot (2026-12-05)

- **ST-SEC-011** no longer flags base64-embedded assets: payloads starting with known
  image/document magics (SVG, PNG, JPEG, GIF, PDF, ZIP, GZIP, …) are skipped, and keyword
  matching now requires the decoded payload to be ≥85% printable text. Previously an
  800 KB embedded SVG could trip the rule because its path data randomly contained `curl`.
- **ST-SEC-001** no longer flags secret *function calls* (`api_key=get_gcp_access_token()`).
- **ST-SEC-005** covert-language matching now requires an action verb within 40 characters
  ("secretly upload…"), instead of firing on prose like "department heads are secretly against…".
- Markdown reports embed relative badge/certificate paths (portable when `.skillattest/` is
  committed to a repository).

### Added

- `examples/workflows/skillattest.yml` — ready-to-copy certification workflow.
- `docs/REALWORLD_PILOT.md` — at-scale validation report (2,138 live skills from 61
  repositories; 0 crashes; 3 rule bugs found and fixed; 486 tests).
- `docs/GO_TO_MARKET.md` — distribution plan (where to list) and monetization
  roadmap (sponsorships → services → paid certification → SaaS → enterprise).
- 9 pilot regression tests (`*PilotRegressions` in the rule test modules).

## [0.1.0] — 2026-12-05

Initial public release.

### Added

- **Multi-format discovery** — `agent-skills` (SKILL.md), `vercel-skills` (`.agents/skills` + `skills-lock.json`), `claude-plugin` (bundles and `marketplace.json`), `mcp-server` (`.mcp.json` / `mcp-config.json` / MCPB), `generic` fallback; single skills, collections and MCP config files.
- **Security scanning** — 22 built-in rules in 7 packs (secrets, prompt injection, shell RCE/destruction/persistence/credential-harvesting, obfuscation, network, manifest hygiene, MCP configuration) with redacted evidence; custom regex rule packs from JSON/YAML; policy thresholds; rule suppressions recorded in certificates; SARIF 2.1.0 output.
- **Functional testing** — `skillattest.yaml` suites (deterministic expectations + optional LLM judge) executed in a layered sandbox: fresh workspace copy, allowlisted environment, namespace/proxy/docker network egress control, rlimits, timeouts, output caps.
- **Certification** — grades A/B/C/F with caps (no suite ⇒ max B; any HIGH finding ⇒ F; collections graded by weakest skill), Ed25519-signed certificate envelopes (embedded public key + SHA-256 fingerprint), SVG badges, markdown reports, canonical tree hashes and byte-exact Vercel `computedHash` reproduction (official test vectors pass).
- **Verification** — signature, algorithm, schema, expiry and content-hash checks; unsigned and tampered certificates fail by design; content drift after certification is detected.
- **CLI** — `scan`, `test`, `certify`, `verify`, `keygen`, `init`, `formats` with a stable exit-code contract (0 success / 1 negative result / 2 operational error), JSON output mode and offline-first behavior (zero network without `SKILLATTEST_LLM_API_KEY`).
- **GitHub Action** — composite action with signing-key secret support, artifact upload and SARIF code-scanning upload; self-certifying CI workflow for this repository.
- **Test suite** — 477 tests: unit tests per module, fixture-driven integration tests (valid / failing / malicious skills, MCP configs, plugin bundles, collections) and real-world scenario tests (certify-verify round-trips, tamper and drift rejection).
