# The execution plan: what to do, in what order, and what can run at the same time

**Who this is for:** you, the founder, working mostly alone (maybe a friend helping).
**How long it covers:** the next 90 days, then a steady-state rhythm.
**How to read it:** Phases are **sequential** — finish one before the next. Tracks inside each phase are **parallel** — do them in the same window, they don't block each other.

---

## The map at a glance

```text
Phase 0            Phase 1           Phase 2            Phase 3            Phase 4
Ship hygiene  ──▶  Get listed   ──▶  Launch loud   ──▶  Earn trust     ──▶  Earn money
(days 1–3)        (days 4–7)        (days 8–21)        (days 22–60)       (days 61–90)

Tracks that run in parallel the whole time:
  [Build track]        — product improvements from the roadmap
  [Story track]        — content, examples, demos, numbers
  [People track]       — issues, PRs, Discords, emails
```

The single rule that decides every priority: **more repos wearing the badge**. If a task doesn't lead to more badges on more repos, it can wait.

---

## Phase 0 — Ship hygiene (days 1–3, sequential)

You already passed an engineering audit (lint clean, 486 tests, 91% coverage, no dependency CVEs, PyPI build checks green). What's left before strangers see it:

1. **Pick the repo identity.** Write the GitHub *About* description (under 120 characters):
   `The trust layer for AI agent skills — scan, sandbox-test and cryptographically certify skills in CI.` Add topics: `agent-skills`, `claude`, `mcp`, `security`, `ci-cd`, `supply-chain`, `code-signing`, `developer-tools`.
2. **Add `FUNDING.yml`** with your GitHub Sponsors username (create the Sponsors profile first — see the monetization playbook, Stage 1).
3. **Cut v0.1.1.** Bump the version, move the CHANGELOG "Unreleased" section under a `0.1.1` heading, tag, push, publish a GitHub Release. This proves releases work before PyPI depends on it.
4. **30-second demo GIF.** Record a terminal: `skillattest certify` on the malicious fixture → grade F, then on the valid fixture → grade A, then `verify`. Use `asciinema` + `agg`, or terminalizer. Put it in `docs/img/demo.gif` and reference it in the README (where the badge images are).

**Done when:** repo looks intentional, a stranger can clone and understand in 60 seconds.

## Phase 1 — Get listed (days 4–7)

The product's front doors. Two doors are mandatory, the rest are bonuses:

**Door 1 — PyPI (half a day, do this first):**

1. Create a PyPI account + API token.
2. Add `[build-system]` is already correct; add `twine` upload from CI via **trusted publishing**: in PyPI → Publishing → add GitHub repo `SaqibMehdi123/SkillAttest`, workflow `release.yml`, environment `pypi`.
3. Create `.github/workflows/release.yml`: on tag push → build with `python -m build` → publish with `pypa/gh-action-pypi-publish` (it supports trusted publishing natively).
4. Tag `v0.1.1` → the workflow publishes. Check `pip install skillattest` works in a clean venv.
5. Update the README quickstart from `pip install git+...` to `pip install skillattest`, and add the PyPI version badge.

**Door 2 — GitHub Marketplace (an afternoon):**

1. From your repo: Marketplace page → "Create an action" (it reads your `action.yml`).
2. Prepare: logo image (512×512, and a 1280×800 card), category *Security*, tags.
3. Description (their form): "Security-scan, sandbox-test and certify AI agent skills in CI. Signed certificates, badges, SARIF for code scanning."
4. Submit for review (typically a few days) — while waiting, do the launch prep below.

**Bonus doors (parallel, one evening each):**

- **awesome-claude-code / awesome-agent-skills PRs.** Find the lists, check their contribution rules, add SkillAttest under a tools/security section. Small PRs get merged fast.
- **MCP registries** (Smithery, Glama, PulseMCP): submit as a security tool for MCP servers (you support `.mcp.json` — lead with that).

**Done when:** `pip install skillattest` works, the Action is listed, and at least two awesome-lists have your PR open.

## Phase 2 — Launch loud (days 8–21)

One week of preparation, then a single coordinated day. **The pilot data is your headline** — "we certified 2,138 real skills and here is what we found" beats any product pitch.

**Prepare (days 8–14), in parallel:**

| Track | Tasks |
| --- | --- |
| Build | Fix the two pilot roadmap items users will hit first: context-aware severity (docs false positives) and nested collection discovery. Ship v0.2.0 with them. |
| Story | Write the launch blog post: "How to know if an agent skill is safe before you install it." Structure: the problem → the 2,138-skill experiment → 3 bugs we found in ourselves → what a certificate looks like → how to try it in 2 minutes. Post on your blog + dev.to + LinkedIn article. |
| Story | Turn the pilot into 3–5 charts (grade distribution, findings by rule, findings by file type). Charts travel further than tables. |
| People | DM 5–10 skill authors you respect (pick ones whose skills graded B): "Hey — I ran your skill through a certification tool I built; it passed. Want a badge + certificate workflow for your repo? I'll set it up with you." A green badge on a popular repo is the best ad that exists. |
| People | Prep Show HN post (title ≤ 80 chars: "Show HN: SkillAttest – CI and trust layer for AI agent skills") and the Reddit posts for r/ClaudeAI and r/mcp. Write them *before* launch day. |

**Launch day (pick a Tuesday or Wednesday):**

1. Morning: Show HN.
2. +2h: Reddit (different angle per subreddit — security for r/mcp, badges for r/ClaudeAI).
3. +4h: X/LinkedIn thread with the charts.
4. All day: answer every comment within 30 minutes. Answering criticism well is the whole game on HN — be technical, be honest about limits (the sandbox honesty will earn you points).

**After (days 15–21):** thank everyone, fix what launch exposed, convert interested authors into badge-wearers, write the "one week later" follow-up post (numbers from launch).

## Phase 3 — Earn trust (days 22–60)

Now it's consistency, not launches. Two parallel tracks:

**Build track:**

1. `skillattest init` wizard polish — make adding a `skillattest.yaml` suite to an existing skill take under 5 minutes (this unlocks A grades for authors, which is the badge everyone wants).
2. The **verification portal** (static site, GitHub Pages): paste a certificate JSON or link → render grade, issuer, expiry, signature check in the browser (pure client-side JS with WebCrypto — no backend to run, no privacy issue). This gives non-CLI users a way to check badges.
3. `--jobs` parallel testing and the remaining roadmap polish, driven by real user issues.

**People track:**

1. Every GitHub issue answered within 24h; label good first issues; thank contributors in the CHANGELOG.
2. Quarterly **"State of Agent Skill Security"** report from pilot data — first real edition ~day 60. This is your credibility engine and press magnet.
3. Keep onboarding flagship repos (goal: 5–10 repos with badges by day 60).

## Phase 4 — Earn money (days 61–90)

With ~1k+ stars, badge-wearing repos, and a portal live, open the revenue doors in order (full detail in [MONETIZATION_PLAYBOOK.md](MONETIZATION_PLAYBOOK.md)):

1. **Announce sponsor tiers** with a concrete "what sponsorship funds" note (e.g., "funds the verification portal and quarterly security reports").
2. **Open the services lane** — a "custom rule packs + marketplace integration" offer, one page on the site, priced.
3. **Paid author certification waitlist** — a simple form; you need ~20 signups to justify building identity verification + the signed-issuer registry.
4. First grant application (NLnet or a security fund) — the pilot report is 80% of the application.

---

## The parallel-tracks cheat sheet

| Track | Runs | Owner | Rhythm |
| --- | --- | --- | --- |
| Build (product) | always | you | ship a small release every 1–2 weeks |
| Story (content) | always | you | 1 substantial piece/week + charts from real data |
| People (community) | always | you | daily issue/Discord triage, 30 min cap |
| Money (revenue) | from day 61 | you | one stage at a time, don't run ahead of trust |

**What blocks what:** PyPI blocks the badge-in-README flow; the demo GIF blocks launch day; the pilot charts block the blog post; 5+ badge-wearing repos block the paid certification waitlist; the portal blocks nothing (it accelerates everything).

## The weekly rhythm (steady state)

- **Monday:** triage issues, pick the week's one product goal.
- **Tue–Thu:** build in the morning, people/story in the afternoon.
- **Friday:** ship (tag + release notes), write the week's post or thread, review the numbers (stars, Action installs, badges seen).
- **One rule:** never let two Fridays pass without a visible improvement. A trust product that visibly improves weekly is the strongest signal you can send.

## Success metrics per phase

| Phase | Metric | Target |
| --- | --- | --- |
| 0–1 | pip installs / week; Action listed | ≥ 50; listed |
| 2 | stars; external badge repos; HN points | 500+; 3; front page attempt |
| 3 | badge repos; portal visits; report readers | 10; 1k/mo; 5k |
| 4 | sponsors; waitlist; first services deal | 3; 20; 1 |
