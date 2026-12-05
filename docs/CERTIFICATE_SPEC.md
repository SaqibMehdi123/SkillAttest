# Certificate specification (schema v1)

A SkillAttest certificate is a JSON envelope produced by `skillattest certify` and verified by `skillattest verify`. Schema id: **`skillattest-certificate/v1`**.

## Envelope

```json
{
  "payload": { "...": "see below" },
  "signature": "base64(Ed25519 signature over canonical_json(payload))",
  "algorithm": "Ed25519",
  "public_key": "base64(raw 32-byte Ed25519 public key)",
  "public_key_fingerprint": "sha256(public_key_raw_bytes) as 64 hex chars",
  "issuer_name": "human-readable issuer, may be empty",
  "tool_version": "skillattest version that signed"
}
```

- `signature` is `null` for unsigned certificates (`--unsigned`); unsigned certificates **always fail verification**.
- The raw public key is embedded so certificates are self-contained. Third-party verifiers should pass `--pubkey` to pin a trusted key (the fingerprint is then also checked).

### Canonical JSON

The signature covers exactly:

```python
json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

Any re-serialization must use this form; changing whitespace alone does not change the signature, changing any value does.

## Payload

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `skillattest-certificate/v1` |
| `issued_at` / `expires_at` | string | UTC timestamps `YYYY-MM-DDTHH:MM:SSZ`; default validity 90 days (`--validity-days`) |
| `tool.name` / `tool.version` / `tool.rules_version` | string | Producing tool and rule pack (`2026.12.0`) |
| `issuer.name` / `issuer.key_fingerprint` | string / string\|null | Issuer identity and SHA-256 fingerprint of the signing key (null when unsigned) |
| `grade` | `A\|B\|C\|F` | Overall grade (see below) |
| `score` | number | Composite score, one decimal |
| `grade_reasons` | string[] | Human-readable explanations for caps and failures |
| `policy.fail_on` | string | Severity threshold policy used during the scan |
| `policy.suppressed_rules` | string[] | Rule ids waived via `--suppress`, sorted — transparency for consumers |
| `evaluation.mode` | string | `deterministic` or `deterministic+llm-judge` |
| `evaluation.llm_model` | string\|null | Judge model when one was actually used |
| `security.passed` | bool | Whether the scan passed the policy |
| `security.counts` | object | Findings per severity across all units |
| `security.total_findings` | int | Total findings |
| `tests.suites/cases/passed/failed/errored/pass_rate` | — | Aggregate functional results |
| `tests.judge_used` / `tests.judge_skipped` | bool / int | Judge participation and skipped-due-to-offline counts |
| `skills[]` | array | One entry per certified skill unit |

Each `skills[]` entry:

| Field | Type | Meaning |
| --- | --- | --- |
| `name` / `format` | string | Unit name and format id (`agent-skills`, `vercel-skills`, `claude-plugin`, `mcp-server`, `generic`) |
| `content_hash` | string | `skillattest-tree-sha256` — deterministic hash over the unit's file tree (paths, sizes, content hashes; excludes `.git`, caches, `.skillattest`) |
| `hash_algorithm` | string | `skillattest-tree-sha256` |
| `vercel_computed_hash` | string\|null | Byte-identical reproduction of the Vercel `skills` CLI `computedHash` for `vercel-skills` units (cross-checkable against `skills-lock.json`); null otherwise |
| `files` | int | File count of the unit |
| `has_suite` | bool | Whether a functional suite ran |
| `findings` | object | Per-severity finding counts for this unit |
| `tests` | object\|null | `cases/passed/failed/errored/pass_rate` for this unit's suite |

## Grading

```
security_score = max(40, 100 − 8×medium − 3×low − 1×info)      # any high/critical ⇒ F
functional_score = suite pass rate × 100
score = 0.5×security + 0.5×functional       (with suite)
      = 0.9×security                        (no suite; grade additionally capped at B)

A ≥ 90   (requires a fully passing suite)
B ≥ 75
C ≥ 60
F < 60, or any finding ≥ HIGH
```

A suite with failures also caps the grade at B. For collections, the certificate carries the **weakest** unit grade and the **minimum** score; `grade_reasons` includes the note.

## Verification algorithm (`skillattest verify`)

1. **Envelope structure** — required fields present, algorithm is `Ed25519`, signature non-null (unsigned ⇒ invalid with an explicit error).
2. **Signature** — Ed25519 verify of `canonical_json(payload)` with the embedded public key, or the pinned `--pubkey` key.
3. **Fingerprint pinning** — when `--pubkey` is given, the envelope's `public_key_fingerprint` must equal the SHA-256 of the pinned key.
4. **Schema check** — `payload.schema == "skillattest-certificate/v1"`.
5. **Expiry** — `expires_at` in the future (skip with `--no-expiry-check`; expiry produces a warning, malformed timestamps are errors).
6. **Content integrity** *(optional, when a skill path is given)* — re-discover skills at the path and recompute `content_hash` per skill; mismatches and missing skills produce warnings.

Exit codes: `0` valid with no warnings · `1` invalid **or** any warning (expired, content drift, skill missing) · `2` operational error (unreadable file, bad key). Warnings never claim validity silently — content drift means "signature valid, but this is no longer the certified content".

## Artifacts layout

`certify` writes to `<path>/.skillattest/` (override with `--out`):

| File | Contents |
| --- | --- |
| `skillattest.cert.json` | The certificate envelope |
| `skillattest-badge.svg` | Grade badge (grade, signed status, score) |
| `report.md` | Human-readable scan + test + grade report |
| `scan.sarif` | SARIF 2.1.0 findings for GitHub code scanning |
