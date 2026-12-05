# The SkillAttest story: what we built, from the first question to today

This is the journey of the project so far — written plainly, so you can read it like a story, share it with a friend, or use it as the "origin story" chapter when people ask *why does this thing exist?*

---

## The beginning: a question nobody could answer

It started with a simple observation about the new world of AI agent skills.

Skills — the `SKILL.md` folders that teach Claude, Cursor, Codex and their cousins new abilities — are a wonderful idea. Anyone can write one, anyone can install one. But that's exactly the problem. A skill is **instructions and code that run with your permissions**: your files, your API keys, your terminal. Installing a stranger's skill is a small act of trust, repeated thousands of times a day across the ecosystem.

And when we asked the obvious question — *"is this skill safe to install? does it even work?"* — nobody had an answer. Not the marketplaces (they show install counts). Not the lockfiles (they prove you got *the file you expected*, not that the file is *benign*). Not the language linters (they don't know what a skill format even is). And nobody, anywhere, was running a skill's own functionality in a sandbox to prove it works.

That gap was the invitation. We decided to build the missing layer: **one tool that scans, tests, grades and signs any skill — and lets anyone verify the answer.**

## Act 1: The skeleton (commit by commit, it began)

Every product needs bones before muscle. The first commits were deliberately boring, and that was the point:

- A build configuration (`pyproject.toml`) so the tool could be installed with `pip`.
- A license — written carefully, because we knew from day one this would be a *trust product with a business future*: free to use and to certify your own skills, but commercial redistribution reserved (source-available). Most people never read it; the ones who matter will.
- An **error taxonomy** — a fancy name for a simple idea: decide *up front* what it means when things go wrong. This later became the stable exit-code contract (`0` = good, `1` = bad result, `2` = the tool itself failed), which is what makes SkillAttest usable in CI at all.
- A tiny **YAML parser we wrote ourselves**. Why on earth write a YAML parser? Because a *trust tool* that pulls in a chain of third-party dependencies would be a bad joke — "install this security tool, it comes with 40 packages of unaudited code." SkillAttest runs on exactly **one** runtime dependency: `cryptography`.

## Act 2: Teaching the machine to read skills

Before you can judge a skill, you have to *recognize* one. The ecosystem has no single format — it has five tribes:

- **Agent Skills** (the open standard): a folder with a `SKILL.md` file.
- **Vercel skills**: a CLI layout with `.agents/skills/` and a `skills-lock.json`.
- **Claude plugins**: bundles with a `plugin.json` and marketplace registries.
- **MCP configs**: `.mcp.json` files describing tool servers.
- Everything else: a **generic** fallback.

We built one discovery engine that understands all of them, plus one detail we're quietly proud of: SkillAttest reproduces Vercel's official `computedHash` **byte-for-byte** — verified against their own test vectors — so our certificates cross-check against their lockfiles. Trust tools don't get to be almost-right.

## Act 3: The security brain

Then came the scanner: **22 rules across 7 packs** — exposed secrets, prompt injection, remote code execution, destructive commands, persistence tricks, credential harvesting, obfuscation (base64 smugglers, hidden unicode), suspicious endpoints, manifest hygiene, and dangerous MCP configurations.

Two decisions mattered more than the rule count:

1. **Crash-bounding.** The scanner must never crash on hostile input — a malformed file becomes a *finding*, not a stack trace. We tested this by feeding it garbage from day one.
2. **Custom rule packs.** Anyone can add rules as JSON/YAML, because we're not arrogant enough to think 22 rules is the final word.

## Act 4: Proving skills actually work

Scanning says "probably not malicious". It says nothing about "does it do what it claims?" So we built the part nobody else has: **sandboxed functional testing**.

Authors write a small `skillattest.yaml` test suite for their skill ("reverse this text and expect that output"). SkillAttest runs each case in a fresh copy of the skill with: the network blocked, the environment scrubbed to an allowlist (your API keys never reach the skill being tested), resource limits, and a hard timeout.

The sandbox has *layers*: a Linux namespace (no network, isolated HOME) when available, resource limits always, and a Docker mode with a locked-down image for genuinely untrusted code. And — this was a deliberate honesty decision — the docs say plainly that the local sandbox *raises attack cost*, it is not a bank vault. A trust tool that overclaims is worse than no tool.

There's also a **pluggable LLM judge**: strictly opt-in, works with any OpenAI-compatible endpoint, and if you don't configure one, SkillAttest never touches the network at all. Determinism by default, intelligence as an option.

## Act 5: Making it official

Now the pieces became a product. The **pipeline** — discover → scan → test → grade → sign — and the **grading system**:

- **A** (≥ 90) requires a functional suite with every case passing. No suite? **Capped at B.** This was a deliberate incentive: if you want the top grade, prove your skill works.
- Any HIGH finding means an automatic **F**. Not certifiable, no exceptions.
- A collection is graded by its **weakest** skill — a marketplace is only as trustworthy as its sketchiest listing.

Then the **certificate**: a JSON envelope with the grade, findings, content hash, expiry — and an **Ed25519 signature** with the public key embedded inside. That one design choice removes the hardest problem in public-key systems (key distribution): anyone can verify any certificate without asking us for anything.

And the **badge**: a small SVG a skill author can commit next to their skill — grade, signature status, score — with the verifiable JSON sitting right behind it.

## Act 6: Trust, but verify — the tests for the trust tool

A trust tool with weak tests is a joke, so we went hard: **477 tests** at release — unit tests for every module (including feeding every rule its attack strings), integration tests over a family of bundled fixtures (a valid skill, a failing skill, a *malicious* skill, an MCP config, a plugin, a collection), and scenario tests that mimic real users: full certification round-trips, **tampered-certificate detection** (flip one byte of the payload → signature fails, exit 1), **content-drift detection** (edit the skill after certification → hash mismatch warning).

The CI runs all of it on three Python versions — and then does something we enjoy: it **certifies SkillAttest's own example skill with the real Action**, uploads the SARIF to code scanning, and fails if the tamper-detection doesn't work. The tool guards the tool.

## Act 7: Going public

Then we shipped it: **v0.1.0**, tagged and released with a GitHub Release, CI green across the matrix. A composite **GitHub Action** (`action.yml`) so any repo can add certification in ten lines of YAML — with signing via a repository secret, artifacts, SARIF, and outputs you can gate on. A full docs suite: architecture, every rule, the certificate spec, the test-suite spec, a security policy with an honest threat model, and a research note explaining the gap we filled.

## Act 8: Meeting the real world — the 2,138-skill pilot

Fixtures are easy. The real ecosystem is not. So we ran the experiment that mattered: **every skill from 61 of the most-starred skill repositories on GitHub — 2,138 skills in total** — through the full certification pipeline.

The results were the best kind: validating *and* humbling.

- **The engine held.** 2,138 out of 2,138 processed. Zero crashes, zero timeouts, median 0.8 seconds per skill — through binary files, megabyte SVGs, PowerShell, Go, everything.
- **The grades made sense.** 85% earned B (clean scan, but no functional suite — the cap working exactly as designed). F concentrated precisely where it should: offensive-security collections, where 45/45 skills failed. Notably, **no real-world skill earned an A**, because none ships a functional test suite — the exact gap SkillAttest exists to close.
- **The pilot found 3 real bugs in us.** A giant embedded SVG whose path coordinates randomly contained the letters `curl` (false positive — fixed). A security-doc example `api_key=get_gcp_access_token()` read as a leaked secret (fixed). The sentence "department heads are secretly against…" flagged as covert behavior (fixed). Each fix shipped with a regression test; the suite grew 477 → **486**.

We wrote it all up in [REALWORLD_PILOT.md](REALWORLD_PILOT.md) — methodology, numbers, false-positive analysis — because a trust tool should publish its own flaws.

## Act 9: Thinking like a business

With the product proven, we planned the future: where to list it (PyPI, GitHub Marketplace, the awesome-lists, MCP registries, launch channels) and how it could make money honestly (sponsors → services → paid author certification → hosted verification → enterprise licenses). That became [GO_TO_MARKET.md](GO_TO_MARKET.md), and then grew into two step-by-step documents: [EXECUTION_PLAN.md](EXECUTION_PLAN.md) (what to do, in order) and [MONETIZATION_PLAYBOOK.md](MONETIZATION_PLAYBOOK.md) (how to make money, stage by stage).

## Act 10: The quality pass — standards check on ourselves

The latest chapter: we audited SkillAttest against industry best practices, the way a reviewer would.

- **Lint:** 91 findings by `ruff` (unused imports, unsorted modules, and friends) — every one fixed, with the few intentional patterns documented inline. Lint is now part of the quality bar, with a pinned config.
- **Coverage:** 90.9% branch coverage, now measured and reported in CI on every run.
- **Dependencies:** audited in a clean environment — zero known vulnerabilities.
- **Packaging:** builds pass `twine check` (PyPI-ready), the wheel ships type markers, Python 3.10–3.13 all green.
- **CI hygiene:** dependency caching and a real coverage report added; Dependabot now watches packages and Actions.
- **README:** rebuilt against research into the best open-source READMEs (Standard Readme spec, high-star project patterns) — hero block, badges, real visuals, quickstart-first structure, FAQ, roadmap.
- **Everything re-verified:** 486/486 tests, end-to-end smoke (certify → verify → tamper → fail), exit codes exact.

## Act 11: The name that was already taken

The product was ready for the world — and the world's package registry said no.

The first PyPI upload came back rejected: `skillcert` already belonged to
someone else. Worse, PyPI never releases names — not even deleted projects
give theirs back. A quick look around showed the old name was crowded
everywhere: a GitHub organization, several training companies, and a dozen
similar-sounding tools.

So we did what a trust product should do — audited before acting. Sixteen
candidate names were checked across PyPI, npm, GitHub, Docker Hub and the
domain registries, and every obvious one — *skillseal, skillsign,
skillguard, skillstamp, skillnotary, skilltrust, skillmark* — turned out to
be an active competitor in the same space. The full audit survives in
[NAMING.md](NAMING.md), complete with the commands to re-run it.

The winner was **SkillAttest**: free on every platform checked, and
*attestation* is the industry's own word for signed evidence — exactly what
the tool produces. One `git mv`, 71 rewritten files, one reversed-string
fixture bug caught by the smoke test, and a green 486-test run later, v0.2.0
shipped under the new name. The lesson the project now teaches by example:
**check the name before you build the brand** — names are supply chains too.

## Where we are now

```text
16 commits · 2 days · 1 developer + AI pair
~5,600 lines of Python · 61 files · 486 tests · 91% branch coverage
22 security rules · 6 skill formats · 2,138 real skills certified · 0 crashes
v0.2.0 released as SkillAttest · CI green · PyPI-ready · Action ready
```

The trust layer exists, it works, and it has already survived the real world once.

**What's next** is written down: get listed ([EXECUTION_PLAN.md](EXECUTION_PLAN.md)), tell the pilot story loudly, put badges on other people's repos, and open the first revenue stage ([MONETIZATION_PLAYBOOK.md](MONETIZATION_PLAYBOOK.md)). The story continues from here — with the best metric a trust product can have: *strangers willing to wear its badge.*
