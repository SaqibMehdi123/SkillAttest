# Changelog

All notable changes to SkillCert are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.

## [0.1.0] — 2026-12-05

Initial public release.

### Added

- **Multi-format discovery** — `agent-skills` (SKILL.md), `vercel-skills` (`.agents/skills` + `skills-lock.json`), `claude-plugin` (bundles and `marketplace.json`), `mcp-server` (`.mcp.json` / `mcp-config.json` / MCPB), `generic` fallback; single skills, collections and MCP config files.
- **Security scanning** — 22 built-in rules in 7 packs (secrets, prompt injection, shell RCE/destruction/persistence/credential-harvesting, obfuscation, network, manifest hygiene, MCP configuration) with redacted evidence; custom regex rule packs from JSON/YAML; policy thresholds; rule suppressions recorded in certificates; SARIF 2.1.0 output.
- **Functional testing** — `skillcert.yaml` suites (deterministic expectations + optional LLM judge) executed in a layered sandbox: fresh workspace copy, allowlisted environment, namespace/proxy/docker network egress control, rlimits, timeouts, output caps.
- **Certification** — grades A/B/C/F with caps (no suite ⇒ max B; any HIGH finding ⇒ F; collections graded by weakest skill), Ed25519-signed certificate envelopes (embedded public key + SHA-256 fingerprint), SVG badges, markdown reports, canonical tree hashes and byte-exact Vercel `computedHash` reproduction (official test vectors pass).
- **Verification** — signature, algorithm, schema, expiry and content-hash checks; unsigned and tampered certificates fail by design; content drift after certification is detected.
- **CLI** — `scan`, `test`, `certify`, `verify`, `keygen`, `init`, `formats` with a stable exit-code contract (0 success / 1 negative result / 2 operational error), JSON output mode and offline-first behavior (zero network without `SKILLCERT_LLM_API_KEY`).
- **GitHub Action** — composite action with signing-key secret support, artifact upload and SARIF code-scanning upload; self-certifying CI workflow for this repository.
- **Test suite** — 477 tests: unit tests per module, fixture-driven integration tests (valid / failing / malicious skills, MCP configs, plugin bundles, collections) and real-world scenario tests (certify-verify round-trips, tamper and drift rejection).
