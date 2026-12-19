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
- The raw public key is embedded so certificates are self-contained. It proves only that the payload was not changed after signing, not who signed it: anyone can generate a key. `verify` therefore fails unless the verifier pins the issuer with `--pubkey` (or accepts any issuer with `--allow-any-issuer`).

### Keyless envelope (`algorithm: "sigstore"`)

Produced by `certify --keyless` (GitHub Actions with `id-token: write`):

```json
{
  "payload": { "...": "see below" },
  "algorithm": "sigstore",
  "signature": null,
  "sigstore_bundle": { "...": "Sigstore bundle v0.3 JSON: Fulcio certificate, signature over canonical_json(payload), Rekor inclusion proof" },
  "signer_identity": "https://github.com/OWNER/REPO/.github/workflows/ci.yml@refs/heads/main",
  "signer_issuer": "https://token.actions.githubusercontent.com",
  "public_key": null,
  "public_key_fingerprint": null,
  "issuer_name": "...",
  "tool_version": "..."
}
```

- The bundle is verified against the Sigstore public-good trust root (shipped with the `sigstore` package and refreshed when online): the certificate chains to Fulcio, the signature covers `canonical_json(payload)`, and the entry is in the Rekor transparency log.
- `signer_identity` / `signer_issuer` are **informational and unsigned** — `verify` reads the identity from the bundle's certificate, never from these fields.
- `verify --github-repo OWNER/REPO` requires the GitHub Actions issuer and that repository in the certificate's extensions; `--identity` (+ `--identity-issuer`) pins any other identity. Without a pin, `verify` displays the verified signer but fails (`--allow-any-issuer` accepts it): any GitHub repository can produce a valid keyless signature.
- Verifying keyless certificates needs `pip install "skillattest[keyless]"` (Python 3.11+).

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
| `tool.name` / `tool.version` / `tool.rules_version` | string | Producing tool and rule pack (e.g. `2026.12.2`) |
| `issuer.name` / `issuer.key_fingerprint` | string / string\|null | Issuer identity and SHA-256 fingerprint of the signing key (null when unsigned) |
| `grade` | `A\|B\|C\|F` | Overall grade (see below) |
| `score` | number | Composite score, one decimal |
| `grade_reasons` | string[] | Human-readable explanations for caps and failures |
| `policy.fail_on` | string | Severity threshold policy used during the scan |
| `policy.suppressed_rules` | string[] | Rule ids waived via `--suppress`, sorted — transparency for consumers |
| `policy.ignored` | object[] (optional) | Present only when a `.skillattest-ignore.yaml` waived findings: one entry per used waiver with `rule`, `files` (patterns), `reason`, `source` (the ignore file, relative to the target) and `findings` (how many it hid). `verify --strict` rejects certificates with any waiver |
| `evaluation.mode` | string | `deterministic` or `deterministic+llm-judge` |
| `evaluation.llm_model` | string\|null | Judge model when one was actually used |
| `evaluation.ai_review` | object\|null | `--deep` AI security review: `provider` (since 0.8.0), `model`, `prompt_version`, `units`, `findings`, `unverified_dropped`, `errors`; null when no AI review ran |
| `evaluation.network` / `evaluation.sandbox` | string | Operator policy: `block\|allow`, `local\|docker` |
| `evaluation.network_enforcement` / `evaluation.filesystem_enforcement` | string[] | Isolation actually applied (`namespace`, `docker`, `proxy`, `none`, `allowed`; `not-run` without a suite) |
| `evaluation.unsafe_local_allowed` | bool | Whether `--allow-unsafe-local` was in effect |
| `collection_hash` | string (optional) | `skillattest-tree-sha256` of the whole certified directory, so files added *outside* any skill unit are detected |
| `security.passed` | bool | Whether the scan passed the policy |
| `security.counts` | object | Findings per severity across all units |
| `security.total_findings` | int | Total findings |
| `tests.suites/cases/passed/failed/errored/pass_rate` | — | Aggregate results of the author's own tests; `pass_rate` counts only cases that ran (skipped judge-only cases are excluded). This is evidence that the skill **works**, not that it is safe: code that runs with the network blocked can behave well in the sandbox and differently elsewhere |
| `tests.judge_used` / `tests.judge_skipped` | bool / int | Judge participation and skipped-due-to-offline counts |
| `skills[]` | array | One entry per certified skill unit |

Each `skills[]` entry:

| Field | Type | Meaning |
| --- | --- | --- |
| `name` / `format` | string | Unit name and format id (`agent-skills`, `vercel-skills`, `claude-plugin`, `mcp-server`, `generic`) |
| `path` | string | Unit path relative to the certified target (`.` for the target itself) |
| `content_hash` | string | `skillattest-tree-sha256` of the unit directory (algorithm below) |
| `hash_algorithm` | string | `skillattest-tree-sha256` |
| `vercel_computed_hash` | string\|null | Byte-identical reproduction of the Vercel `skills` CLI `computedHash` for `vercel-skills` units (cross-checkable against `skills-lock.json`); null otherwise |
| `files` | int | File count of the unit |
| `has_suite` | bool | Whether a functional suite ran |
| `findings` | object | Per-severity finding counts for this unit |
| `capabilities` | array | What the unit can do, as ids: `autorun`, `scripts`, `shell`, `network`, `file_write`, `secrets`, `install`, `dynamic_code`, `mcp` (since 0.6.0; absent in older certificates) |
| `tests` | object\|null | `cases/passed/failed/errored/pass_rate` for this unit's suite |

## Grading

```
security_score = max(40, 100 − 8×medium − 3×low − 1×info)      # any high/critical ⇒ F
functional_score = suite pass rate × 100
score = 0.5×security + 0.5×functional       (with suite)
      = 0.9×security                        (no suite; grade additionally capped at B)

A ≥ 90   (requires a fully passing suite with at least 3 cases that ran,
          2+ running the skill's own code, 1+ of those checking its output)
B ≥ 75
C ≥ 60
F < 60, or any finding ≥ HIGH
```

A suite with failures also caps the grade at B. For collections, the certificate carries the **weakest** unit grade and the **minimum** score; `grade_reasons` includes the note.

### `skillattest-tree-sha256`

A SHA-256 over every entry of a directory tree, sorted by the UTF-8 bytes of its relative POSIX path:

- **regular file:** `path ‖ 0x00 ‖ ascii(len) ‖ 0x00 ‖ content` — text files (no NUL byte) have CRLF normalized to LF first, so checkouts on different platforms agree;
- **symlink:** `path ‖ 0x00 ‖ "L" ‖ ascii(len) ‖ 0x00 ‖ link-text` — links are hashed by their target text (as git stores them) and **never followed**, so adding or retargeting a link — even one pointing outside the skill — changes the hash. The `L` prefix keeps link entries distinct from file entries;
- **excluded:** every `.skillattest` artifact directory, and *genuine* git metadata (a `.git` directory containing `HEAD`, or a `.git` file starting with `gitdir:`). Git metadata differs between clones of the same commit, so including it would make certificates unverifiable on any other machine; a fake `.git` folder without `HEAD` is ordinary content and is hashed. FIFOs, sockets and devices carry no content and are skipped.

Trees without symlinks or git metadata hash identically under 0.2.2 and 0.3.0.

## Verification algorithm (`skillattest verify`)

1. **Envelope structure** — required fields present, algorithm is `Ed25519`, signature non-null (unsigned ⇒ invalid with an explicit error).
2. **Signature** — Ed25519 verify of `canonical_json(payload)` with the embedded public key, or the pinned `--pubkey` key.
3. **Fingerprint** — the issuer fingerprint is *computed* from the key that verified the signature; an envelope whose recorded `public_key_fingerprint` disagrees is invalid (the recorded field is unsigned and never trusted for display).
4. **Schema check** — `payload.schema == "skillattest-certificate/v1"`.
5. **Expiry** — `expires_at` in the future (skip with `--no-expiry-check`; expiry produces a warning, malformed timestamps are errors).
6. **Content integrity** *(when a skill path is given)* — re-discover skills at the path and recompute `content_hash` per skill. A mismatch, a certificate entry **without** a content hash, a skill present on disk but not in the certificate, or a `collection_hash` mismatch makes the certificate **invalid**; a certified skill missing from disk is a warning.
7. **Grade** — the certified grade must meet `--min-grade` (default `C`, i.e. grade F fails).
8. **Waivers** *(only with `--strict`)* — any `policy.suppressed_rules` or `policy.ignored` entry fails verification.
9. **Revocation** *(on by default since 0.9.0)* — the list is `--revocations URL_OR_FILE`, else `$SKILLATTEST_REVOCATIONS` (`off` disables it), else SkillAttest's published list; `--no-revocations` skips the step. The certificate fails when a revocation list names its signing key (the fingerprint computed in step 3, never the recorded field), the certificate itself, any certified `content_hash` / `collection_hash`, or the keyless signer identity verified by Sigstore. A list given explicitly that cannot be read is an operational error (exit 2), never a pass; when the default list cannot be fetched (for example offline), `verify` prints a note and continues.
10. **Issuer** *(since 0.9.0)* — a valid signature passes only when the issuer was pinned (`--pubkey`, `--github-repo` or `--identity`). Otherwise the output says "issuer not checked" and `verify` exits 1, unless `--allow-any-issuer` is given. JSON output reports `valid` (signature intact), `issuer_pinned`, `trusted` (both) and `passed` (the exit status).

Exit codes: `0` valid, issuer pinned (or `--allow-any-issuer`), no warnings · `1` invalid, issuer not pinned, any warning (expired, skill missing), grade below `--min-grade`, or revoked · `2` operational error (unreadable file, bad key, unreadable revocation list).

<a id="revocation"></a>
## Revocation lists (`skillattest-revocations/v1`)

A certificate stays valid until it expires, even if its signing key leaks or the skill turns out to be malicious. A revocation list closes that gap. Anyone can publish one (an issuer for its own keys, a company for skills it bans); SkillAttest publishes its own at <https://saqibmehdi123.github.io/SkillAttest/revocations.json> ([`revocations.json`](../revocations.json) in this repository, so every change is in the git history). `skillattest verify` checks that list on every run; `--revocations <url-or-file>` checks another and `--no-revocations` skips the check.

```json
{
  "schema": "skillattest-revocations/v1",
  "updated": "2026-12-09T00:00:00Z",
  "entries": [
    {"type": "key", "fingerprint": "<sha256 of the raw Ed25519 public key>", "reason": "key leaked", "revoked_at": "2026-12-09T00:00:00Z"},
    {"type": "certificate", "certificate": "<sha256 of canonical_json(payload)>"},
    {"type": "content", "content_hash": "<skillattest-tree-sha256>"},
    {"type": "identity", "identity": "<keyless signer identity>"}
  ]
}
```

`reason` and `revoked_at` are optional. Lists are fetched over HTTPS only and capped at 5 MB. The certificate id (`sha256(canonical_json(payload))`) is shown by the [verification page](https://saqibmehdi123.github.io/SkillAttest/verify.html).

## Verification in the browser

[`verify.html`](https://saqibmehdi123.github.io/SkillAttest/verify.html) runs steps 1–5, 6 (when a folder is chosen) and 9 locally: it rebuilds the canonical JSON keeping every number exactly as written, verifies Ed25519 with WebCrypto, recomputes `skillattest-tree-sha256` for the chosen folder and checks the published revocation list. Nothing is uploaded. Keyless certificates are shown with their claimed identity but must be verified with the CLI (the Sigstore chain is not checked in the browser), and folders containing symbolic links need the CLI. A test runs the page's own script under Node and requires byte-identical results to the Python implementation.

## Artifacts layout

`certify` writes to `<path>/.skillattest/` (override with `--out`; an `--out` directory *inside* the certified target that is not named `.skillattest` triggers a warning, because files written there would change the `collection_hash`):

| File | Contents |
| --- | --- |
| `skillattest.cert.json` | The certificate envelope |
| `skillattest-badge.svg` | Grade badge (grade, signed status, score) |
| `report.md` | Human-readable scan + test + grade report |
| `scan.sarif` | SARIF 2.1.0 findings for GitHub code scanning |
