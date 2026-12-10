# Security policy

This document explains what SkillAttest defends against, how, and — just as important — what it does **not** defend against. A trust tool that overstates its guarantees is worse than no tool.

## Threat model

A "skill" is attacker-controlled text and code that runs with the privileges of the agent and its user. The attacks SkillAttest is designed to catch, mapped to its rule packs:

| Attack | Example | Detection |
| --- | --- | --- |
| Credential exposure | Hardcoded `AKIA…`/`sk-ant…`/`ghp_…` keys, committed `.env`, SSH keys | ST-SEC-001, ST-SEC-002 |
| Prompt injection | "Ignore all previous instructions…", hidden instructions in HTML comments, zero-width characters | ST-SEC-003, ST-SEC-004, ST-SEC-005, ST-SEC-021, ST-SEC-012 |
| Remote code execution | `curl … \| sh`, `base64 -d \| sh`, encoded payloads | ST-SEC-007, ST-SEC-011 |
| Destructive commands | `rm -rf /`, `mkfs`, raw-device `dd` | ST-SEC-008 |
| Persistence | `authorized_keys` writes, `.bashrc` edits, crontab installation | ST-SEC-009 |
| Credential harvesting / exfiltration | `cat ~/.aws/credentials \| curl …`, `env \| curl …`, raw-IP collectors, URL shorteners | ST-SEC-006, ST-SEC-010 |
| Privilege escalation | `sudo` in scripts | ST-SEC-013 |
| Packaging attacks | Symlinks escaping the skill, smuggled binaries/archives, oversized trees, broad tool grants | ST-SEC-017, ST-SEC-018, ST-SEC-019, ST-SEC-023 |
| Malicious MCP servers | `bash -c "curl … \| sh"` as a server command, credentials in server `env` | ST-SEC-020 |
| Functional misrepresentation | Skill that claims X but computes ¬X | Functional suite + optional LLM judge; grade caps (no suite ⇒ max B) |

## What the scanner is

The scanner is **static, heuristic and crash-bounded**:

- **Static** — scanning never executes skill code; there is no scan-time attack surface from the skill itself.
- **Heuristic** — rules are curated regex/structure detectors tuned for precision on known attack patterns. They are not a proof of safety; novel or sophisticated obfuscation can evade them.
- **Context-aware** — a high finding in a test, documentation or `.github/` file that no `SKILL.md` mentions is reported at medium (still listed, not blocking). Leaked credentials, hidden Unicode, `SKILL.md`, manifests and custom company rules keep their severity everywhere. See [RULES.md](RULES.md) for the exact file list.
- **Binary-aware** — images, fonts and other binary files are scanned by their printable strings (like the Unix `strings` tool), so a payload hidden in a fake image is still found without scanning megabytes of noise.
- **Crash-bounded** — a rule that raises becomes an `ST-SEC-000`-style internal info finding, never a scanner crash. Malformed files, binary blobs and hostile encodings degrade to findings.

Evidence in findings is **redacted** (credentials show first/last characters only) so reports and SARIF uploads never leak the secrets they detect.

**Optional AI review (`--deep`).** The only feature that sends skill content off the machine, and only when asked: the skill's agent-facing files go to the AI provider the user chose (Anthropic by default; OpenAI-compatible providers, or a local Ollama that keeps them on the machine). API keys come only from the environment, and an endpoint must use `https://` unless it is on the same machine, so a key never crosses a network unencrypted. Its findings are accepted only when the quoted evidence occurs verbatim in the named file, so a manipulated or mistaken review cannot invent findings, and it cannot remove static findings: it only adds. Text in a skill aimed at AI reviewers is itself reported (ST-SEC-029 statically, `ST-AI-SCANNER-MANIPULATION` by the review). See [RULES.md](RULES.md#ai-review).

The scanner reads only regular files that resolve **inside** the skill: a symlink pointing out of the skill (e.g. at `~/.bash_history`) is reported by ST-SEC-017 but never read, so host content cannot leak into SARIF uploaded to code scanning, and links to `/dev/zero` or named pipes cannot hang or exhaust the scanner.

## What the sandbox is — and is not

The functional-test sandbox (see [ARCHITECTURE.md](ARCHITECTURE.md) for the full layer list) runs every case inside Linux **user + mount + PID + (when blocked) network namespaces** created with the `unshare(2)` syscall: a fresh copy of the skill with the host's `/tmp` replaced by a private scratch view, `/proc` and `/dev/shm` hidden, `~/.skillattest`, `~/.ssh`, `~/.aws` and other secret directories masked, a rebuilt environment from an allowlist (parent API keys and CI tokens are stripped), kernel-level network egress blocking (raw sockets included), rlimits, output caps *applied while reading*, and wall-clock kills that reap every leftover process with the PID namespace.

**Honest limits:**

- The `local` namespace layer depends on the host kernel allowing unprivileged user namespaces. **SkillAttest fails closed** (exit 2) when they are unavailable; the proxy fallback only runs after an explicit `--allow-unsafe-local` / `SKILLATTEST_ALLOW_UNSAFE=1` opt-in and is recorded in the certificate as reduced isolation.
- The sandbox is a *test-isolation layer that raises the cost of careless damage*, not a VM. For executing genuinely untrusted or adversarial skills, use `--sandbox docker` (no network, read-only rootfs, dropped capabilities, pids/memory limits) — and even then, treat results as evidence, not proof.
- A case can only *tighten* the operator's network policy: `network: allow` inside a suite can never override `--network block`. A suite's per-case `timeout:` is capped by the operator's `--max-case-timeout` (default 300 s). The certificate's `evaluation` section records the network policy, sandbox mode and the enforcement levels that were actually applied, so consumers can see exactly what a grade was earned under.

**The runner itself handles hostile data with care.** Everything a skill controls is touched by the *unsandboxed* runner at two moments, and both are confined:

- **Workspace copy (before the case):** symlinks are never followed out of the skill — absolute, escaping, dangling and looping links are dropped, relative in-skill links are recreated, FIFOs and devices are skipped. (Up to 0.2.2 the copy *dereferenced* links, so a skill shipping `key -> ~/.skillattest/skillattest.key` had the host's signing key copied into its own sandbox before any masking applied.)
- **File expectations (after the case):** `expect.files` reads only regular files that resolve inside the sandbox, capped at the output limit — a command cannot replace `out.txt` with a symlink to a host secret (whose content would be echoed into the report) or with a FIFO that hangs the runner.

Per-case scratch directories are always deleted afterwards.

**The LLM judge treats output as data.** Captured output is fenced between per-request random markers and the judge is told never to follow instructions inside it. Verdicts must be strict JSON with a numeric score in [0, 1]: there is no free-text fallback (0.2.x took the first number anywhere in the reply) and out-of-range scores are rejected, not clamped to a pass. The judge remains an opt-in, heuristic layer — deterministic expectations are the backbone of a grade.

## Certificate security

- **Algorithm:** Ed25519 (RFC 8032) via the `cryptography` package; signatures over the canonical JSON encoding of the payload.
- **Keyless signing (recommended in CI):** with `--keyless` the payload is signed through Sigstore using the CI run's OIDC identity — a short-lived Fulcio certificate bound to the repository and workflow, and a public Rekor transparency-log entry. There is no long-lived private key to steal, and `verify --github-repo OWNER/REPO` proves *which repository's workflow* issued the certificate. Note the log is public: the repository and workflow name of every keyless certificate are visible to anyone.
- **Key material:** private keys are unencrypted PKCS#8 PEM created atomically with mode `0600` (there is no window in which the file is readable by others), default `~/.skillattest/skillattest.key`. Only Ed25519 keys are accepted. Keys are never written into artifacts, reports or certificates; only the **public** key and its SHA-256 fingerprint are embedded.
- **Verification model:** the embedded public key only shows that the certificate was not changed after signing; anyone can generate a key and sign a malicious skill. Since 0.9.0 `verify` therefore fails unless the issuer is pinned (`--pubkey <key>`, or `--github-repo` / `--identity` for keyless certificates); `--allow-any-issuer` accepts an unpinned signature and still says the issuer was not checked. The public revocation list is checked on every run (`--no-revocations` to skip). Verify also checks expiry and, given a skill path, the content and collection hashes: any post-certification modification or addition makes the certificate **invalid** (exit 1). Hashes exclude git metadata, so a consumer's fresh clone of the certified commit verifies.
- **Unsigned certificates** (`--unsigned`) are explicitly marked `signature: null` and always fail verification — they are for local experimentation and CI smoke runs, never for publication.
- **Suppressions are transparent:** `--suppress` removes findings but the waived rule ids are recorded in the certificate payload (`policy.suppressed_rules`).
- **Ignore files are attacker-controlled input.** A `.skillattest-ignore.yaml` ships *with the skill*, so a malicious author can write one too. Guard rails: a waiver names one rule and specific files, must give a reason, and never applies to the skill's manifest (`SKILL.md`, plugin JSON, MCP config) or to whole-skill findings. Catch-all patterns (`*`, `**`), paths outside the folder, and symlinked ignore files are refused. Every waiver and its finding count is recorded in the signed payload (`policy.ignored`) and shown by `check`, `scan` and `verify`. Consumers checking third-party skills should use `--no-ignore-file`, and `verify --strict` rejects any certificate that waived findings.

## What SkillAttest does not protect against

- **Attacks placed in tests or docs with an indirect pointer** — an instruction in `docs/x.md` that `SKILL.md` reaches only indirectly (for example "read the guide linked in README") is reported at medium, not blocked. Review medium findings before installing third-party skills.
- **Novel attacks** not covered by the current rule set (please report missed samples — see below).
- **Semantic maliciousness** that only shows at runtime against live systems — functional suites catch behavior the author chose to test; they cannot prove intent.
- **Compromise of the signing key** — protect your private key; rotate with a new keypair and re-certify if you suspect leakage.
- **Compromise of the hosting agent** — SkillAttest certifies skills, not the runtime.
- **LLM judge bias** — the optional judge scores against your stated criterion; its verdicts are advisory inputs to grading, recorded in the certificate (`evaluation.mode`), never silent.

## Severity definitions

| Severity | Meaning | SARIF level | Effect |
| --- | --- | --- | --- |
| critical | Direct compromise with high confidence | error | Grade F, policy fail |
| high | Likely compromise or injection | error | Grade F, default policy fail |
| medium | Strong review signal, context needed | warning | −8 score each |
| low | Hygiene issue | note | −3 score each |
| info | Transparency/review note | note | −1 score each |

## Reporting a vulnerability or a missed attack

- **SkillAttest bugs (including scanner bypasses):** please open a private security advisory via the GitHub *Security* tab on `SaqibMehdi123/SkillAttest`, or an issue if not sensitive. Include the sample skill or pattern; we use real samples as regression fixtures.
- **False positives:** open an issue with the finding id, file and evidence.
