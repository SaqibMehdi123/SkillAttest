# Research notes: the agent-skills trust gap

*Internal research notes behind SkillAttest (December 2026). These observations motivated the design; they are not claims about any specific vendor's roadmap.*

## Background: skills became infrastructure

Agent skills — packaged instructions plus scripts that extend what an AI agent can do — went from novelty to infrastructure during 2025–2026. Every major ecosystem now has its own packaging:

- the **Agent Skills** open standard (`SKILL.md` + optional `scripts/`, `references/`, `assets/`), consumed by Anthropic Claude and dozens of clients;
- **skills.sh / Vercel skills** (`.agents/skills/` installs with a `skills-lock.json`);
- **Claude Code plugin** bundles and marketplaces;
- **MCP servers** configured via `.mcp.json`;
- community hubs and marketplaces redistributing all of the above.

A skill is not data. Its markdown is **instructions the agent will follow**, and its scripts are **code that runs with the user's credentials**. Installing a third-party skill is therefore a supply-chain decision — the same class of decision as adding a dependency to a production system.

## The trust gap

What a user wants to know before installing a skill: *Is this skill safe, and does it do what it claims?* What today's ecosystem provides instead:

| Existing mechanism | What it gives you | What it doesn't |
| --- | --- | --- |
| Marketplace listings, install counts, stars | Popularity | Popularity is not safety; injected skills can ride install momentum before anyone reads line 40 of a setup script |
| Lockfile hashes (e.g. Vercel `computedHash`, package integrity fields) | **Integrity** — the bits you installed are the bits the author shipped | Nothing about whether those bits are *safe*; a perfectly hash-verified skill can contain prompt injection or `curl \| sh` |
| Frontmatter/manifest specs (Agent Skills, plugin.json, MCPB) | A well-defined *format* | Format validation says nothing about content; the spec's job is interoperability, not vetting |
| Language linters & secret scanners (bandit, semgrep, gitleaks, …) | Good per-language static analysis | Not skill-format-aware (no SKILL.md frontmatter, plugin bundles or MCP-config semantics), no functional testing, no certification artifact, no CI story for skills |
| Prompt-injection research & detectors | Pattern knowledge | Isolated scripts/demos, not a maintained lifecycle tool that also tests, grades and signs |
| CI test badges | "Its own tests pass" | No security policy, no sandbox isolation story, no signed, portable verdict |
| Code signing (e.g. Sigstore-style) | **Origin** — who published it | Nothing about behavior; a signed malicious skill is still malicious |
| Sandboxing runtimes (Docker, namespaces, firejail) | Isolation infrastructure | No verdicts, no integration with skill formats or marketplaces |
| MCP security write-ups & audit gists | Awareness | One-off, unmaintained, not reproducible in CI |

**Nobody combines format-aware security scanning, sandboxed functional testing, cryptographic certificates and CI integration across *all* the major skill formats.** That intersection is SkillAttest's niche. Each ingredient exists somewhere; the composition — aimed at skills, runnable offline, in one command — does not.

## Design constraints derived from the gap

1. **Cross-format neutrality.** A trust tool that only reads one ecosystem's packaging fragments trust further. SkillAttest's discovery layer normalizes five formats plus a generic fallback into one `SkillUnit` pipeline.
2. **Compatibility, not competition.** Where an ecosystem already has a hash (Vercel's `computedHash`), SkillAttest reproduces it byte-for-byte — verified against official test vectors — so certificates *cross-check* against existing lockfiles instead of introducing a second source of truth.
3. **Offline-first.** A tool that phones home before it can say "this skill is safe" is itself a supply-chain risk and a CI annoyance. SkillAttest makes zero network calls unless the user explicitly configures the optional LLM judge.
4. **Minimal footprint.** One runtime dependency (`cryptography`, for Ed25519). Even YAML parsing is a built-in subset parser, because a trust tool people are afraid to install protects no one.
5. **Crash-bounded scanning.** Rules run against attacker-controlled bytes; a rule failure must become a finding, never a crash.
6. **Verdicts that compose.** Stable exit codes, SARIF for code scanning, JSON envelopes for agents, signed certificates for marketplaces — the artifacts are designed to be consumed by machines, not just humans.
7. **Honest grading.** Grades are capped: no functional suite ⇒ max B (an A requires proof of function); any HIGH finding ⇒ F; a collection is as weak as its weakest skill.

## Verified compatibility work

- **Vercel `skills` CLI `computedHash`:** the algorithm was reproduced exactly and validated against all three official test vectors (`testing/hash.py`; the vectors are pinned in the test suite). Certificates for Vercel-installed skills carry both SkillAttest's canonical tree hash and the Vercel hash.
- **Agent Skills spec:** name pattern (`^[a-z0-9][a-z0-9-]*$`), frontmatter contract and folder conventions are enforced by the manifest rule pack (ST-SEC-015/016) and discovery.

## Non-goals

- SkillAttest is **not a marketplace**, not a registry, and does not host skills.
- It is **not a proof of safety** — it is reproducible evidence: findings, test results, policy and content hash, signed. Consumers still decide.
- It does **not** rate skills' *quality or usefulness* — only safety signals and functional proof.
- It does not sandbox the *hosting agent*, only the skill's test execution.

## Related reading

- [ARCHITECTURE.md](ARCHITECTURE.md) — how the constraints above map to modules.
- [SECURITY.md](SECURITY.md) — the threat model in detail, including what SkillAttest deliberately does not claim.
- [RULES.md](RULES.md) — the current rule inventory.
