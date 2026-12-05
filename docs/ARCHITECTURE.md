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
| `formats/` | Format-neutral discovery. `formats/base.py` turns a path into a list of `SkillUnit` objects (name, format, files, symlinks, manifest). Adapters exist for `agent-skills`, `vercel-skills`, `claude-plugin`, `mcp-server` and `generic`. `formats/frontmatter.py` is a fault-tolerant YAML frontmatter parser. |
| `yamlite.py` | Dependency-free YAML-subset parser used for test suites and custom rule packs (mappings, lists, scalars, flow values, block scalars, comments). |
| `security/` | `rules/` holds seven rule packs (22 rules, `RULES_VERSION = 2026.12.0`); `scanner.py` runs every rule over every unit, loads custom regex packs, applies suppressions, and crash-bounds rule execution. `models.py` defines `Finding`, `Severity`, `UnitScan`, `ScanReport`. |
| `testing/` | `suite.py` loads/validates `skillattest.yaml`; `sandbox.py` materializes isolated workspaces and executes commands under policy; `runner.py` evaluates expectations into `RunSummary`; `judges.py` is the optional LLM judge; `hash.py` computes the canonical tree hash and the Vercel-compatible `computedHash`. |
| `cert/` | `models.py` builds the certificate payload (`skillattest-certificate/v1`), computes grades and runs full verification; `signer.py` does Ed25519 keygen/sign/verify; `badge.py` renders the SVG badge. |
| `report/` | Console output, SARIF 2.1.0 for code scanning, markdown report. |
| `pipeline.py` | The `certify` orchestration and the CI exit-code contract. |
| `cli.py` / `api.py` | Argparse CLI (stable exit codes) and the library façade. |
| `errors.py`, `config.py` | Typed error taxonomy (`SkillAttestError` subclasses) and environment-derived configuration. |

## Key invariants

1. **Scanning never executes skill code.** The security scan is purely static: rules read files, they never run them. Only `test`/`certify` execute anything, and only inside the sandbox.
2. **Scanner crash-bounding.** A rule that raises is converted into an `ST-INTERNAL-000` info finding; a malicious or corrupted file can produce findings, never a stack trace. (A trust tool must fail open on its own bugs.)
3. **Deterministic artifacts.** The certificate binds the skill's content via `skillattest-tree-sha256` (see below); the same tree always hashes identically, on every platform.
4. **No ambient authority.** Sandboxed commands receive an allowlisted environment (`PATH`, locale, `TZ`, `TERM`, `SYSTEMROOT` only) — API keys and CI tokens from the parent process are stripped before execution.
5. **Offline-first.** Without `SKILLATTEST_LLM_API_KEY`, no code path performs network I/O. The judge is constructed only when the key is present.

## Content hashing (`testing/hash.py`)

- `canonical_tree_hash(unit_path)` — deterministic SHA-256 over the sorted relative paths, sizes and content hashes of every file in the unit (excluding `.git`, `__pycache__`, `node_modules`, `.skillattest`, `.venv`). Recorded as `content_hash` in certificates and re-checked by `skillattest verify` to detect post-certification drift.
- `vercel_computed_hash(unit_path)` — byte-for-byte reproduction of the Vercel `skills` CLI `computedHash` (verified against the official test vectors), so SkillAttest certificates can be cross-checked against `skills-lock.json` for skills installed via the Vercel CLI.

## Sandbox layers (`testing/sandbox.py`)

Every test case runs through, in order:

1. **Workspace copy** — `shutil.copytree` of the skill into a fresh temp dir (`.git`, caches excluded, symlinks not followed); per-case fixture files are written into the copy. The original skill is never modified.
2. **Environment rebuild** — from the allowlist; `HOME` and `TMPDIR` point into the sandbox copy; `SKILLATTEST_SANDBOX=1` marks the child.
3. **Network egress control** — best-effort, layered:
   - `local` mode: a Linux user+network namespace via `unshare -rn` when the kernel allows it (enforcement = `namespace`); otherwise sink proxies (`http://127.0.0.1:9`) on all proxy variables (enforcement = `proxy`). The namespace attempt is probed once and cached; a kernel refusal at run time (transient per-uid quota) is detected and retried once under the proxy fallback.
   - `docker` mode: `docker run --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 512m` (enforcement = `docker`).
4. **Resource limits** (POSIX, `local` mode): `RLIMIT_NOFILE 256`, `RLIMIT_FSIZE 32 MiB`, `RLIMIT_AS 2 GiB`, applied in the child via `preexec_fn`.
5. **Process control** — own session (`start_new_session`), wall-clock timeout with process-group `SIGKILL`, stdin from `/dev/null`, output capped at 1 MiB.

The actual enforcement that applied is recorded per case (`network_enforcement`), so reports never overstate isolation. Limits of this model are documented in [SECURITY.md](SECURITY.md).

## Grading (`cert/models.py`)

- Security score: `100 − 8×medium − 3×low − 1×info`, floored at 40.
- Functional score: suite pass rate × 100.
- Blend: 50/50 with a suite; `security × 0.9` without (and capped at B — an A requires proof of function).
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

`tests/` contains 486 tests across three tiers:

1. **Unit tests** per module — frontmatter/yamlite parsing (incl. malformed input), each rule pack with attack strings, hashing (including the three official Vercel `computedHash` vectors), sandbox semantics (env allowlist, HOME isolation, network enforcement labeling, timeouts), signing round-trips and tampering, badge/SARIF/markdown renderers, grading edge cases, CLI exit codes.
2. **Integration tests** over bundled fixtures — a valid skill, a failing skill, a malicious skill, a generic package, a Claude plugin with a hostile MCP server, an MCP config, Vercel-layout and collection repositories.
3. **Real-world scenario tests** (`test_realworld.py`) — end-to-end user workflows through the CLI: certify → verify round-trip, tampered certificate rejection, content-drift rejection, malicious-skill grading, policy thresholds, unsigned certification, SARIF structure.

Everything runs offline; the suite is the CI gate (`.github/workflows/ci.yml`).
