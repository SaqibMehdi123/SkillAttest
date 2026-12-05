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
- **Crash-bounded** — a rule that raises becomes an `ST-SEC-000`-style internal info finding, never a scanner crash. Malformed files, binary blobs and hostile encodings degrade to findings.

Evidence in findings is **redacted** (credentials show first/last characters only) so reports and SARIF uploads never leak the secrets they detect.

## What the sandbox is — and is not

The functional-test sandbox (see [ARCHITECTURE.md](ARCHITECTURE.md) for the full layer list) runs every case inside Linux **user + mount + PID + (when blocked) network namespaces** created with the `unshare(2)` syscall: a fresh copy of the skill with the host's `/tmp` replaced by a private scratch view, `/proc` and `/dev/shm` hidden, `~/.skillattest`, `~/.ssh`, `~/.aws` and other secret directories masked, a rebuilt environment from an allowlist (parent API keys and CI tokens are stripped), kernel-level network egress blocking (raw sockets included), rlimits, output caps *applied while reading*, and wall-clock kills that reap every leftover process with the PID namespace.

**Honest limits:**

- The `local` namespace layer depends on the host kernel allowing unprivileged user namespaces. **SkillAttest fails closed** (exit 2) when they are unavailable; the proxy fallback only runs after an explicit `--allow-unsafe-local` / `SKILLATTEST_ALLOW_UNSAFE=1` opt-in and is recorded in the certificate as reduced isolation.
- The sandbox is a *test-isolation layer that raises the cost of careless damage*, not a VM. For executing genuinely untrusted or adversarial skills, use `--sandbox docker` (no network, read-only rootfs, dropped capabilities, pids/memory limits) — and even then, treat results as evidence, not proof.
- A case can only *tighten* the operator's network policy: `network: allow` inside a suite can never override `--network block`. The certificate's `evaluation` section records the network policy, sandbox mode and the enforcement levels that were actually applied, so consumers can see exactly what a grade was earned under.

## Certificate security

- **Algorithm:** Ed25519 (RFC 8032) via the `cryptography` package; signatures over the canonical JSON encoding of the payload.
- **Key material:** private keys are PKCS#8 PEM with mode `0600`, default `~/.skillattest/skillattest.key`. Keys are never written into artifacts, reports or certificates; only the **public** key and its SHA-256 fingerprint are embedded.
- **Verification model:** self-contained by default (embedded public key); `verify --pubkey <key>` pins a trusted issuer — recommended for marketplaces and agents verifying third-party certificates. Verify also checks expiry and, given a skill path, the content hash (post-certification modification ⇒ warning + exit 1).
- **Unsigned certificates** (`--unsigned`) are explicitly marked `signature: null` and always fail verification — they are for local experimentation and CI smoke runs, never for publication.
- **Suppressions are transparent:** `--suppress` removes findings but the waived rule ids are recorded in the certificate payload (`policy.suppressed_rules`).

## What SkillAttest does not protect against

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
