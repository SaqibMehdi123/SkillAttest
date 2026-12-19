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

## Other skill scanners (checked December 2026)

Dedicated skill scanners do exist, and some are stronger than SkillAttest at finding malicious skills. What we found:

| Tool | What it is | How it differs from SkillAttest |
| --- | --- | --- |
| [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) (Apache-2.0, `pip install cisco-ai-skill-scanner`) | Local scanner for agent skills: rules, plus optional LLM and behavioural analysers | Its README reports results on the independent MalSkillBench dataset; with its LLM judge it catches far more than rules alone. It does not run a skill's own tests or sign a certificate. |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) (Apache-2.0 client) | Scans MCP servers and skills on your machine | Needs a Snyk account and token, and sends tool descriptions and skills to Snyk's servers for analysis. Free tier has a daily limit. |
| skills.sh audits (Snyk, Socket, Gen Agent Trust Hub) | Security results shown on skill listing pages | Hosted results for listed skills; not a tool you run on your own unpublished skill or in your CI. |

Where SkillAttest is different: it runs offline by default, it also runs the author's own tests in a sandbox, it signs a certificate that anyone can verify later, and it reads several skill formats (Agent Skills, Claude Code plugins, MCP config, Vercel skills).

### Head-to-head with Cisco skill-scanner

We ran Cisco skill-scanner 2.3.3 with its default, local analysers only (no LLM, nothing sent anywhere) on the same samples as SkillAttest 0.9.0. Full table: [benchmarks/COMPARISON.md](../benchmarks/COMPARISON.md).

| Samples both tools can read | SkillAttest 0.9.0 | Cisco skill-scanner 2.3.3 (rules only) |
| --- | --- | --- |
| Attacks blocked, our corpus (37) | 32 | 17 |
| Legitimate skills wrongly blocked, our corpus (25) | 3 | 4 |
| First-party skills wrongly blocked (367) | 8 | 13 |

Read this with three caveats:

1. **The corpus is ours.** We wrote the attacks and the rules, so this test favours SkillAttest. An independent dataset is the fairer measure, and we haven't published one yet.
2. **Cisco without its LLM.** Cisco's README reports much higher detection with its LLM analyser turned on. We compared rules with rules.
3. **Formats.** Cisco reads SKILL.md skills only. 5 corpus samples and 91 first-party units are MCP configs or plugins without a SKILL.md, so they are left out above.

Anyone can repeat this: `python -m benchmarks.run --tool "name=command {path}"` scores any scanner on the same samples, and `benchmarks/adapters/cisco_skill_scanner.py` does it for Cisco skill-scanner.

## Design constraints derived from the gap

1. **Cross-format neutrality.** A trust tool that only reads one ecosystem's packaging fragments trust further. SkillAttest's discovery layer normalizes five formats plus a generic fallback into one `SkillUnit` pipeline.
2. **Compatibility, not competition.** Where an ecosystem already has a hash (Vercel's `computedHash`), SkillAttest reproduces it byte-for-byte — verified against official test vectors — so certificates *cross-check* against existing lockfiles instead of introducing a second source of truth.
3. **Offline-first.** A tool that phones home before it can give a verdict is itself a supply-chain risk and a CI annoyance. `scan`, `check`, `test` and `certify` make no network calls unless the user turns on the optional AI review (`--deep`). `verify` fetches the public revocation list by default; `--no-revocations` turns that off.
4. **Minimal footprint.** One runtime dependency (`cryptography`, for Ed25519). Even YAML parsing is a built-in subset parser, because a trust tool people are afraid to install protects no one.
5. **Crash-bounded scanning.** Rules run against attacker-controlled bytes; a rule failure must become a finding, never a crash.
6. **Verdicts that compose.** Stable exit codes, SARIF for code scanning, JSON envelopes for agents, signed certificates for marketplaces — the artifacts are designed to be consumed by machines, not just humans.
7. **Honest grading.** Grades are capped: no functional suite ⇒ max B (an A requires the author's own tests to pass, with at least 3 cases that ran, at least 2 of them running the skill's own code, and at least 1 of those checking what the code produced; beyond that minimum it does not judge how good the tests are); any HIGH finding ⇒ F; a collection is as weak as its weakest skill.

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
