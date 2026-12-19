# Architecture

SkillAttest is a pipeline tool: it **discovers** skill units, **scans** them statically, **tests** them in sandboxes, **grades** the results, and **signs** a certificate. This document maps the modules, the dataflow and the invariants that make the tool trustworthy.

```
                        ┌────────────────────────────────────────────────┐
                        │                    cli.py                       │
                        │  scan | test | certify | verify | keygen | ... │
                        └───────────────┬────────────────────────────────┘
                                        │
        ┌───────────────────────────────▼───────────────────────────────┐
        │                         pipeline.py                            │
        │   discover → scan → test → grade → sign → badge/report/sarif   │
        └──┬──────────────┬──────────────────┬──────────────┬───────────┘
           │              │                  │              │
┌──────────▼─────┐ ┌──────▼────────┐ ┌────────▼────────┐ ┌──▼──────────────┐
│ formats/       │ │ security/     │ │ testing/        │ │ cert/           │
│ discovery &    │ │ rules (22) →  │ │ suite → sandbox │ │ models (grade,  │
│ adapters →     │ │ scanner →     │ │ → runner →      │ │ payload) →      │
│ SkillUnit      │ │ ScanReport    │ │ RunSummary      │ │ signer → badge  │
└────────────────┘ └───────────────┘ └─────────────────┘ └─────────────────┘
           │              │                  │                     │
           └──────────────┴────────┬─────────┴─────────────────────┘
                                   ▼
                          report/ (console, SARIF 2.1.0, markdown)
```

## Module map

| Module | Responsibility |
| --- | --- |
| `fsutil.py` | Filesystem safety primitives shared by every layer: component-wise containment (`is_within`), genuine git-metadata detection, validation of skill-authored relative paths, and `read_contained_file` (regular files inside a root only — no escaping symlinks, FIFOs or devices; bounded reads). |
| `formats/` | Format-neutral discovery. `formats/base.py` turns a path into a list of `SkillUnit` objects (name, format, files, symlinks, manifest). Adapters exist for `agent-skills`, `vercel-skills`, `claude-plugin`, `mcp-server` and `generic`; marketplace `source` paths are confined to the marketplace root. `formats/frontmatter.py` is a fault-tolerant YAML frontmatter parser. |
| `yamlite.py` | Dependency-free YAML-subset parser used for test suites and custom rule packs (mappings, lists, scalars, flow values, block scalars, comments). |
| `security/` | `rules/base.py` is the rule framework (`Rule`, `PatternRule` with literal prefilters and a `refine` hook, the contained `ScanContext`, central evidence redaction); pack modules hold the 28 built-in rules (`RULES_VERSION = 2026.12.8`); `taxonomy.py` maps each rule to the OWASP Agentic Skills Top 10 and CWE; `scanner.py` runs every rule over every unit, loads custom regex packs, applies suppressions, and crash-bounds rule execution. `models.py` defines `Finding`, `Severity`, `UnitScan`, `ScanReport`. `capabilities.py` derives the plain-language capability label recorded in scans and certificates; `deep_review.py` is the optional `--deep` AI review (Anthropic SDK, lazy import; other providers through `ai_providers.py`, a standard-library client for OpenAI-compatible APIs), which keeps only findings whose quoted evidence occurs verbatim in the named file. |
| `testing/` | `suite.py` loads/validates `skillattest.yaml`; `sandbox/` executes commands under policy (below); `runner.py` evaluates expectations into `RunSummary`; `judges.py` is the optional LLM judge; `hash.py` computes the canonical tree hash and the Vercel-compatible `computedHash`. |
| `testing/sandbox/` | `policy.py` (policy, results, allowlisted env), `workspace.py` (symlink-safe skill copy + fixtures), `namespace.py` (Linux user/mount/PID/net isolation), `docker.py`, `unsafe.py` (explicit opt-in fallback), `streams.py` (bounded, portable output capture); `__init__.py` holds `preflight` and the fail-closed `run_command` dispatcher. |
| `cert/` | `models.py` builds the certificate payload (`skillattest-certificate/v1`), computes grades and runs full verification; `signer.py` does Ed25519 keygen/sign/verify; `badge.py` renders the SVG badge. |
| `report/` | Console output, SARIF 2.1.0 for code scanning, markdown report. |
| `remote.py` | `check`/`scan` of a GitHub URL: tarball download to a temporary folder with defensive extraction (no links, `..` or unsafe names; size and file-count caps), commit SHA from the pax header, cleanup on exit. |
| `pipeline.py` | The `certify` orchestration (key → discover → scan → test → grade → sign → artifacts) and the CI exit-code contract. |
| `cli.py` / `api.py` | Argparse CLI (stable exit codes) and the library façade. |
| `errors.py`, `config.py` | Typed error taxonomy (`SkillAttestError` subclasses) and environment-derived configuration. |

## Key invariants

1. **Scanning never executes skill code.** The security scan is purely static: rules read files, they never run them. Only `test`/`certify` execute anything, and only inside the sandbox.
2. **Hostile files cannot reach outside the skill.** Every read of skill-controlled data — scanning, hashing, the sandbox copy, file expectations — goes through `fsutil`: symlinks are never followed out of the skill, special files are never opened, reads are bounded.
3. **Scanner crash-bounding.** A rule that raises is converted into an `ST-INTERNAL-000` info finding; a malicious or corrupted file can produce findings, never a stack trace. (A trust tool must fail open on its own bugs.)
4. **Reproducible artifacts.** The certificate binds the skill's content via `skillattest-tree-sha256` (see below); the same tree hashes identically on every platform *and in every clone*.
5. **Fail closed.** Without the isolation the operator asked for, nothing runs (exit 2) — no silent degradation.
6. **No ambient authority.** Sandboxed commands receive an allowlisted environment (`PATH`, locale, `TZ`, `TERM`, `SYSTEMROOT` only) — API keys and CI tokens from the parent process are stripped before execution.
7. **Offline-first.** Without `SKILLATTEST_LLM_API_KEY`, no code path performs network I/O. The judge is constructed only when the key is present.

## Content hashing (`testing/hash.py`)

- `canonical_tree_hash(unit_path)` — deterministic SHA-256 over every regular file (CRLF-normalized text) and every symlink (hashed by its link text, never followed) in the unit, sorted by path. Excluded: `.skillattest` artifact directories and genuine git metadata (a `.git` with `HEAD`), which differs between clones of the same commit. Recorded as `content_hash` (and, over the whole target, `collection_hash`) and re-checked by `skillattest verify`. Files are read one at a time, so memory stays bounded by the largest file. Exact encoding: [CERTIFICATE_SPEC.md](CERTIFICATE_SPEC.md#skillattest-tree-sha256).
- `vercel_computed_hash(unit_path)` — byte-for-byte reproduction of the Vercel `skills` CLI `computedHash` (verified against the official test vectors), so SkillAttest certificates can be cross-checked against `skills-lock.json` for skills installed via the Vercel CLI.

## Sandbox layers (`testing/sandbox/`)

Before the first case, `preflight` checks the requested isolation exists (docker daemon reachable, or namespaces available unless `--allow-unsafe-local`); otherwise the run stops with exit 2. Every test case then runs through, in order:

1. **Workspace copy** (`workspace.py`) — the skill is copied into a fresh per-case temp dir: regular files copied, relative in-skill symlinks recreated, absolute/escaping/dangling links dropped, FIFOs and devices skipped, `.skillattest/` excluded; per-case fixture files are validated and written into the copy. The original skill is never modified, and the temp dir is always deleted afterwards.
2. **Environment rebuild** (`policy.py`) — from the allowlist; `HOME` and `TMPDIR` point into the sandbox copy; `SKILLATTEST_SANDBOX=1` marks the child; the case's `env:` is added.
3. **Isolation:**
   - `local` mode (`namespace.py`): user + mount + PID (+ network when blocked) namespaces created with the `unshare(2)` *syscall* (never the PATH-resolvable binary). Inside: private `/tmp`, hidden `/proc` and `/dev/shm`, masked `$HOME` secret dirs/files, kernel-level egress blocking (enforcement = `namespace`). The capability probe runs once per process in a throwaway child.
   - `docker` mode (`docker.py`): `docker run --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 512m` with only the sandbox markers and the case env passed in (enforcement = `docker`).
   - explicit opt-in fallback (`unsafe.py`): sink proxies (`http://127.0.0.1:9`) only, NO filesystem/process isolation (enforcement = `proxy` / `none`, recorded in the certificate).
4. **Resource limits** (POSIX): `RLIMIT_NOFILE 256`, `RLIMIT_FSIZE 32 MiB`, `RLIMIT_AS 2 GiB`.
5. **Process control** — wall-clock timeout (sub-second precision; suite timeouts capped by `--max-case-timeout`), stdin from `/dev/null`, output capped *while reading* (`streams.py`); leftover processes die with the PID namespace or process group.
6. **Evaluation** (`runner.py`) — the unsandboxed runner reads `expect.files` only as regular files inside the sandbox.

The actual enforcement that applied is recorded per case, so reports never overstate isolation. Limits of this model are documented in [SECURITY.md](SECURITY.md).

## Grading (`cert/models.py`)

- Security score: `100 − 8×medium − 3×low − 1×info`, floored at 40.
- Functional score: suite pass rate × 100.
- Blend: 50/50 with a suite; `security × 0.9` without (and capped at B — an A requires proof of function).
- The A minimum: a fully passing suite with at least 3 cases that ran, at least 2 of them running the skill's own code, and at least 1 of those checking what the code produced (`_a_minimum_gaps`). Anything less caps at B, with the gap listed in the reasons.
- Any HIGH/CRITICAL finding → F regardless of score.
- A collection's grade is the **weakest** of its units; the score is the minimum.

## Certificate envelope (`cert/signer.py`)

```
{ payload, signature, algorithm: "Ed25519",
  public_key (base64 raw 32B), public_key_fingerprint (sha256 hex),
  issuer_name, tool_version }
```

The signature covers `canonical_json(payload)` — `json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False)` UTF-8. Embedding the raw public key makes certificates self-contained; `verify --pubkey` pins a trusted key and also checks the fingerprint matches. Verification steps and the full payload schema are specified in [CERTIFICATE_SPEC.md](CERTIFICATE_SPEC.md).

## Testing strategy

`tests/` contains ~600 tests across four tiers (sandbox-dependent tests carry `@pytest.mark.sandbox` and run on Linux; symlink tests carry `@pytest.mark.symlinks`):

1. **Unit tests** per module — frontmatter/yamlite parsing (incl. malformed input), each rule pack with attack strings, hashing (including the three official Vercel `computedHash` vectors), sandbox semantics (env allowlist, HOME isolation, network enforcement labeling, timeouts), signing round-trips and tampering, badge/SARIF/markdown renderers, grading edge cases, CLI exit codes.
2. **Integration tests** over bundled fixtures — a valid skill, a failing skill, a malicious skill, a generic package, a Claude plugin with a hostile MCP server, an MCP config, Vercel-layout and collection repositories.
3. **Real-world scenario tests** (`test_realworld.py`) — end-to-end user workflows through the CLI: certify → verify round-trip, tampered certificate rejection, content-drift rejection, malicious-skill grading, policy thresholds, unsigned certification, SARIF structure.
4. **Regression suites** — `test_regressions_0_3_0.py` pins every defect fixed in the 0.3.0 audit (sandbox escapes, clone-reproducible hashing, key handling, attribution); `test_rule_precision_pilot2.py` pins each real-world false positive together with the attacker variant that must still be detected; `*PilotRegressions` classes cover pilot 1.

Everything runs offline; the suite is the CI gate (`.github/workflows/ci.yml`).
