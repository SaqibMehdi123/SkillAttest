# Changelog

All notable changes to SkillAttest are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.

## [0.2.2] — 2026-12-06

Security hardening release. An independent audit of the published 0.2.1 wheel
(reproduced with a 33-check harness; 32 reproduced on a Docker-less Linux
runner) found the sandbox and certificate trust model exploitable by a
hostile skill suite. All findings are fixed here and covered by regression
tests (486 → 488 tests).

### Fixed — sandbox escapes (critical)

- **Removed the unsandboxed rerun.** `run_command` used to retry a command
  *without* its namespace when the command's own stderr looked like an
  `unshare` failure — so a skill could print `unshare failed`, get rerun on
  the host, read the parent's secrets from `/proc/*/environ` and exfiltrate
  them while still receiving a signed grade. The fallback is gone; skill
  stderr can never weaken isolation again.
- **Suite `network: allow` can no longer override `--network block`.**
  A suite may only tighten the operator's network policy.
- **Suite file paths are confined to the sandbox.** `files:` fixtures and
  `expect.files` targets must be relative and free of `..`/`~`/drive
  components; absolute host paths (which previously wrote or read arbitrary
  host files, even in `--sandbox docker` mode) are rejected at parse time
  with exit 2.
- **Real namespace isolation on Linux.** Local mode now runs each case in
  user + mount + PID (+ network when blocked) namespaces created via the
  `unshare(2)` syscall (not the PATH-resolvable binary): the host's `/tmp`
  is replaced with a private scratch view, `/proc` and `/dev/shm` are
  hidden, `$HOME` secret directories (`.skillattest`, `.ssh`, `.aws`,
  `.gnupg`, `.kube`, `.docker`, `.config/{gcloud,gh}`, `.netrc`,
  `.git-credentials`) are masked, and leftover background processes are
  killed with the PID namespace.
- **Fail closed.** When namespaces are unavailable (some CI runners,
  containers with user namespaces disabled), `test`/`certify` now exit 2
  with guidance instead of silently degrading to proxy-only blocking. The
  proxy fallback requires an explicit `--allow-unsafe-local` /
  `SKILLATTEST_ALLOW_UNSAFE=1` opt-in and is recorded in the certificate.
- **Bounded memory.** Output is capped while being read; a command printing
  600 MB against a 1 MB cap no longer buffers it all.
- **Docker preflight.** `--sandbox docker` checks the daemon *before* any
  case runs; a missing daemon is an operational error (exit 2), not a
  failing test.

### Fixed — certificate trust (critical)

- **Issuer fingerprint is now computed, never trusted.** `verify` derives
  the fingerprint from the key that actually verified the signature and
  rejects envelopes whose recorded fingerprint disagrees — an attacker can
  no longer display the victim's fingerprint on their own certificate.
- **Post-certification additions are detected.** `verify` rejects skills
  (and, via a new `collection_hash`, any file — e.g. a root `install.sh`)
  that appeared after certification, and content drift is now a hard
  failure instead of a warning.
- **Everything shipped is hashed and scanned.** `node_modules`, `.venv`,
  `__pycache__`, `.pytest_cache` and `.git*` are no longer excluded from
  the canonical hash or the scanner; only the `.skillattest` artifact
  directory is excluded. Marketplace plugins in dot-folders
  (`./.p`) resolve correctly (prefix `./` strip bug).
- **`verify` shows and enforces the grade.** The grade is printed, grade F
  exits 1 by default, and `--min-grade {A,B,C,F}` sets the threshold.
  Grade F badges read `failed · F`, never `verified`.
- **Duplicate skill names no longer share test results**; results are keyed
  by unit path, and each certified skill records its `path`.
- **`certify` on an MCP config file** writes artifacts next to the file
  instead of crashing.

### Fixed — grading and CI honesty

- A malformed suite makes `certify` exit 2 (as documented) instead of
  warning and continuing with grade B.
- An untouched `skillattest init` placeholder suite earns no credit (the
  unit is graded as if untested, capped at B) — the template now carries a
  `# skillattest-placeholder` marker.
- A judge-only case with no LLM configured is `skipped`, not `passed`, and
  caps the grade at B; pass rate counts only cases that ran.
- Cases that assert nothing (`exit_code: null` with no stream/file/judge
  check) are rejected at parse time instead of auto-passing.
- `--suppress` is now visible everywhere: report.md, badge (`sup:N`),
  `verify` output and the certificate JSON.
- Invalid regexes in suites produce a clean error (exit 2), not a traceback.
- `--version` reads the single source of truth (`skillattest.__version__`;
  pyproject uses `dynamic = ["version"]`), fixing the 0.2.0/0.2.1 mismatch.

### Fixed — scanner accuracy

- New detections: `bash <(curl …)`, `bash -c "$(curl …)"`, `curl … |
  /bin/sh` (any path-prefixed shell), download-then-run
  (`curl -o … && sh`), backslash-continued commands, `rm -rf ~` and
  `rm -rf "$HOME"` (exactly, not `~/subdir`), Python/env exfiltration
  helpers, and new secret formats (GitHub fine-grained PATs, Hugging Face,
  Groq, Brevo, Postgres URLs with passwords).
- Evasion fixes: the 2 MB scan cap is now 32 MB (padding can no longer hide
  payloads), and a NUL byte no longer marks a file as binary/skipped.
- False-positive fixes: "override the default lint rules", "do not show the
  user raw stack traces" and "send the API key in the Authorization header"
  are no longer flagged; override/exfiltration rules now require
  agent-instruction and egress-destination context.
- **Central redaction:** every rule's evidence passes through the secret
  redactor, so a token on a line that matches several rules can no longer
  leak in full through the other rule's SARIF snippet.
- SARIF artifact URIs are now relative to the scan root, so GitHub
  annotations land on the right file for skills in subfolders.

### Changed

- Certificates record the evaluation policy: network policy, sandbox mode,
  network/filesystem enforcement levels actually applied, and whether
  `--allow-unsafe-local` was used.
- Canonical tree hashes change in this release (fewer exclusions); content
  drift between 0.2.1 and 0.2.2 certificates is expected — re-certify.

## [Unreleased]

## [0.2.1] — 2026-12-05

- Version bump and PyPI publishing workflow fix (trusted publishing via
  GitHub Actions OIDC).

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
