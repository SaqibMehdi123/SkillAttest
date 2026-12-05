# The architecture, explained like a story: every layer, every decision, and the *why* behind it

This document teaches you how SkillAttest is designed — not by listing modules (that's [ARCHITECTURE.md](ARCHITECTURE.md), the technical reference), but by walking through the reasoning. If you've ever wondered "why did they build it this way and not the obvious other way?", this is your answer key.

---

## The metaphor: a border checkpoint for skills

The easiest way to hold SkillAttest's architecture in your head is to picture an airport's border control. A skill arrives at the checkpoint. Then:

```text
1. PASSPORT CHECK   →  What kind of traveler is this?      (formats/ — discovery)
2. BACKGROUND CHECK →  Any red flags in the records?       (security/ — scanning)
3. PRACTICAL EXAM   →  Can this person actually drive?     (testing/ — sandbox)
4. THE STAMP        →  Entry granted, on record, dated.    (cert/ — grade + signature)
5. ANYONE CAN CHECK →  The stamp is on the passport.       (verify + badge)
```

Every module is one desk in this checkpoint, and — importantly — **no desk talks out of turn**. The background-check officer doesn't grade; the stamping officer doesn't re-run the background check. Each desk does one job, hands over a standardized piece of paper, and the next desk takes it from there.

That's the first and most important design decision:

> **Decision 1 — A pipeline of independent stages connected by plain data.**
> **Why:** each stage must be replaceable and independently testable. Discovery can learn a new format without the scanner knowing; the scanner can gain rules without the tester caring. When the pilot revealed that doc-files cause false positives, we changed *severity policy* — one desk — without touching the others. Loose coupling isn't academic elegance here; it's what lets a trust tool evolve without breaking its promises.

## The five desks, up close

### Desk 1: `formats/` — "Who are you, exactly?"

The first problem in a multi-ecosystem world is *recognition*: is this folder an Agent Skill, a Vercel skill, a Claude plugin, an MCP config, or just a pile of files?

`formats/` answers that and returns a standardized internal object — a `SkillUnit` — no matter which format walked in: where it lives, which files belong to it, which file is its manifest, and its content hash.

> **Decision 2 — One internal representation for every format (the adapter pattern).**
> **Why:** the other four desks shouldn't care about formats. Everything downstream — rules, sandbox, signing — operates on `SkillUnit`, so supporting format #7 tomorrow means writing one adapter, not rewriting the pipeline. This is exactly how SkillAttest avoids the trap that general-purpose linters fell into: they understand *code*, not *skills*; we understand skills *structurally*.

One detail deserves its own story: Vercel's `skills` CLI computes a `computedHash` for lockfiles. We reverse-engineered it and now reproduce it **byte-for-byte** — verified against Vercel's own three official test vectors.

> **Decision 3 — Byte-compatible hashing with the ecosystem's existing lockfile.**
> **Why:** our certificate and their lockfile must agree about *what the skill is*. If two tools hash the same files differently, verification turns into "which authority do you believe?" — the exact disease we're curing. Compatible hashes mean SkillAttest *strengthens* existing tooling instead of competing with it.

### Desk 2: `security/` — the background check

Twenty-two rules in seven packs (secrets, prompt injection, shell attacks, obfuscation, network, manifest hygiene, MCP config), all built on one small framework: a `Rule` receives a `ScanContext` (lazy, cached, size-capped access to the unit's files) and returns findings. Anyone can add more rules by dropping JSON/YAML rule packs — no Python needed.

The scanner wraps every rule in a crash boundary: if a rule throws, it becomes a *finding* about the rule's failure — never a crash of the scan.

> **Decision 4 — Crash-bounded scanning: hostile input can produce findings, never stack traces.**
> **Why:** the pilot's whole result — *2,138 of 2,138 processed, zero crashes* — rests on this. A security tool that dies on a weird file in someone's CI pipeline stops the build for the wrong reason and gets uninstalled the same day. Robustness against hostile input isn't a feature; it's the license to exist.
>
> **Decision 5 — Heuristic rules with recorded evidence, not AI judgment.**
> **Why:** every finding carries rule ID, file, line, and a sanitized evidence snippet. A human (or an agent) can check the reasoning. An LLM might be right, but "trust me" is not an audit trail — and auditability is the product. This is also why rule *precision* matters so much: the pilot found our three false-positive bugs, and we fixed them publicly, with regression tests. A trust tool that hides its mistakes is a marketing tool.

### Desk 3: `testing/` — the practical exam

This is the part nobody else has. An author writes a `skillattest.yaml` suite — "run this command, expect this output" — and SkillAttest runs every case inside a sandbox:

- a **fresh copy** of the skill (the original is never touched),
- the **environment scrubbed**: only an allowlist of variables passes through — the parent's API keys never reach the skill under test,
- a **fresh `$HOME`** so tests can't read your real config files,
- **network blocked** (Linux namespaces when available; a proxy-fallback when not; Docker mode for hard isolation),
- **rlimits and a wall-clock timeout** so nothing hangs or eats the machine.

If the network is blocked but the test *needed* the network, the harness says so honestly instead of silently failing: the result is labeled with how enforcement happened.

> **Decision 6 — Layered isolation, honestly labeled, with Docker for the paranoid.**
> **Why:** there is no such thing as a perfect sandbox on a shared machine, and pretending otherwise would make us liars. So the design is *layers* (each raises attack cost) plus *honest documentation* of what each layer does and doesn't guarantee, plus a Docker mode (`--read-only`, `--cap-drop ALL`, `--pids-limit`, `--memory`) for genuinely untrusted code. Security people respect tools that state their limits. Overclaiming is the fastest way to lose the audience whose trust you need most.
>
> **Decision 7 — The LLM judge is pluggable and strictly opt-in.**
> **Why:** deterministic by default. With no `SKILLATTEST_LLM_API_KEY` set, SkillAttest never touches the network — which makes results reproducible in CI, keeps secrets private, and lets air-gapped enterprises adopt the tool unchanged. When someone *wants* fuzzy judgment ("does this output *read like* a good summary?"), any OpenAI-compatible endpoint plugs in. The default answer of the trust layer must never depend on a third-party model's mood.
>
> **Decision 8 — Grading caps at B without a functional suite.**
> **Why:** incentives. A clean scan only proves "probably not malicious", never "works as advertised". If that could earn an A, nobody would write test suites. The cap creates a ladder: B for free, A for authors who prove function. The pilot confirmed the ecosystem is 100% at the bottom of that ladder — which is exactly the behavior gap SkillAttest was built to change.

### Desk 4: `cert/` — the stamp

The pipeline's verdict becomes a **certificate**: a JSON envelope with the payload (grade, score, findings summary, skill hash, expiry) and an **Ed25519 signature** over the payload's canonical JSON. A matching **SVG badge** renders the verdict for humans.

Two decisions here define the whole trust model:

> **Decision 9 — The public key is embedded inside the certificate.**
> **Why:** key distribution is the hardest problem in public-key systems — ask any PKI administrator. By embedding the key (and its SHA-256 fingerprint) in the signed envelope, we make every certificate self-contained: *verify without asking anyone for anything*. Want a stronger guarantee? `--pubkey issuer.pub` pins the certificate to an issuer you already trust. Verification went from an infrastructure project to a one-liner.
>
> **Decision 10 — Issuer-centric trust, not a central certificate authority.**
> **Why:** a startup appointing itself the universal judge of skills would be both untrustworthy and unadoptable. Instead, *anyone* can issue: individual authors, companies for their internal marketplaces, and (later) SkillAttest itself as a commercial, identity-verified issuer. A certificate means "issuer X verified content Y at time Z" — and the market decides which issuers to pin. This neutrality is also the business: selling *attestation* (our issuer brand) rather than *permission*, which would be both unlovable and unsellable.

The signature covers `canonical_json(payload)` — sorted keys, stable separators — and the payload includes the **content hash** of the skill itself. So `verify` catches two different attacks: a forged certificate (signature fails) and a *real* certificate for *edited* content (hash mismatch).

### Desk 5: `report/` and `verify` — the readable record

Findings and grades flow out in four shapes: **console** (humans in a hurry), **markdown** (committed next to the skill), **SARIF 2.1.0** (the industry-standard format GitHub code scanning and every security dashboard already speaks), and the **badge**.

> **Decision 11 — Speak the ecosystem's formats: SARIF, badges, stable exit codes.**
> **Why:** adoption is won at the integration seam. SARIF means SkillAttest findings appear in the same GitHub Security tab people already watch. Exit codes (`0` pass / `1` negative result / `2` operational error) are a *documented, stable contract* so CI can branch on them — note the distinction between "the skill failed policy" (1) and "the tool broke" (2); conflating those two is a classic CI tooling sin. The tool goes where the users already are; it never asks users to come to it.

## The glue: decisions you can't see, but would miss

> **Decision 12 — One runtime dependency (`cryptography`), and a hand-rolled YAML subset.**
> **Why:** a supply-chain trust tool shipping with a fat dependency tree would be self-refuting — every transitive dependency is attack surface we're asking users to *trust us about*. So: one dependency, audited (clean), plus `yamlite`, our own deliberately tiny YAML-subset parser for frontmatter and suites. Fewer wheels, fewer surprises, smaller proof burden.

> **Decision 13 — Offline-first as an architectural property, not a config flag.**
> **Why:** it flows through everything: deterministic results (CI reruns match), secret privacy, no telemetry temptation, air-gapped enterprise compatibility. It also draws a bright line for the future SaaS: the hosted layer is a *convenience add-on*, never a dependency of the core — the moment verification requires our servers, neutrality is dead.

## The system-design practices the codebase follows

These are the industry patterns quietly at work, and why each earns its place:

| Practice | Where | Why it matters here |
| --- | --- | --- |
| **Layered architecture** (CLI → pipeline → domain → renderers) | overall shape | the CLI is a thin skin; the whole engine is importable as a library (`skillattest.api`) for marketplaces and platforms |
| **Ports-and-adapters** (formats) | `formats/` | new ecosystem = new adapter; core untouched |
| **Plugin extension points** | rule packs, judges | third parties extend without forking |
| **Stable contracts** | exit codes, cert schema v1, SARIF | integrations must survive upgrades — versioned schemas, semver, changelog |
| **Crash-bounded error taxonomy** | scanner, runner, CLI | hostile input degrades to *findings*, never crashes |
| **Fail-closed verification** | signer, verify | any ambiguity in a signature check = INVALID, not "probably fine" |
| **Testing pyramid** | 486 tests | unit (rules vs attack strings) → fixture integration (valid/failing/malicious skills) → scenario (real user journeys: tamper, drift, round-trip) |
| **Dogfooding CI** | `.github/workflows/ci.yml` | the repo's own CI self-certifies its example skill and fails if tamper-detection breaks |
| **Quality gates as code** | ruff pinned config, 90.9% branch coverage in CI, Dependabot, `twine check` | the standards a reviewer would apply, applied automatically on every commit |
| **Honest security docs** | SECURITY.md, sandbox limits | a trust product's real deliverable includes its own threat model |
| **Specs as docs** | CERTIFICATE_SPEC, TEST_SUITE_SPEC | the file formats are open specifications — third parties can build on them without reading our code |

## Following one skill through the whole machine

To make it concrete — a skill called `quick-setup-helper` arrives:

1. **Discovery** recognizes the `SKILL.md` frontmatter → an `agent-skills` `SkillUnit`; its files are enumerated and hashed.
2. **Scanner** runs all 22 rules. `SKILL.md:8` matches the instruction-override pattern; `scripts/setup.sh` matches RCE, credential harvesting, persistence. Findings: 24 high, 6 medium… the *evidence* is captured line-by-line.
3. **No functional suite** exists — tests are skipped, and the grade cap is noted.
4. **Grading**: any HIGH → automatic **F**. Exit code 1: "completed, negative result".
5. **A certificate is still written** — signed, marked failed — because a *rejection record* is as valuable as an approval: it's evidence, not just a verdict.
6. **Reports** render to console (red FAIL), SARIF (32 results for code scanning), markdown (committed to the skill's repo), and an F badge.

Had it been a healthy skill with a passing suite: **A**, exit 0, green badge, and anyone can later run `skillattest verify cert.json` — signature, expiry, and content hash — to confirm nothing changed.

## If you want to change something

Where to touch, and what you'll need to keep intact:

- **Add a skill format** → new adapter in `formats/`, register it; return `SkillUnit`s. Nothing else changes.
- **Add a security rule** → subclass `Rule` (or ship a JSON/YAML pack); findings flow everywhere automatically.
- **Change grading policy** → `cert/models.py` — but remember: the *contract* (A/B/C/F meaning) is public and stable; policy tweaks need a schema version bump.
- **Add a report format** → new renderer in `report/`; subscribe to the same data.
- **Harden the sandbox** → `testing/sandbox.py`; keep the honesty — enforcement must stay *labeled*, never silently downgraded.

## The design philosophy in three sentences

**Be neutral:** SkillAttest records and verifies; it doesn't decree. **Be verifiable:** every claim it makes — grade, hash, signature — can be checked by anyone, offline, with one command. **Be honest about limits:** the sandbox raises attack cost, the rules are heuristics, the pilot found our own bugs — and we published them. In the trust business, honesty isn't a virtue; it's the product.
