# Go-to-market: where to list SkillAttest and how to make money with it

**Status:** post-v0.1.0, pilot-validated (2,138 real skills, 0 crashes) · **Audience:** maintainer

SkillAttest is a trust layer, and a trust layer is only worth what its adoption is
worth. This document is the distribution plan (where to list it so people find
it) and the business plan (every feasible way to monetize, in realistic order).

---

## 1. Launch readiness (already done)

- [x] Public repo, source-available license (community use free; commercial
      redistribution reserved), CI green on 3 Python versions
- [x] `action.yml` composite GitHub Action with signing, artifacts and SARIF
- [x] PyPI-installable package (`pip install skillattest`), zero heavy dependencies
- [x] 486 offline tests; real-world validation (`docs/REALWORLD_PILOT.md`)
- [x] Docs: architecture, rules, certificate spec, test-suite spec, contributing

Pre-launch gaps (do during week 1–2 of listing, not before): PyPI upload,
GitHub Marketplace listing metadata (branding tile + 30 s asciinema/GIF),
`FUNDING.yml`, a one-page landing site (can be GitHub Pages).

---

## 2. Where to list it (in priority order)

### Tier 1 — the two canonical listings (do first)

| Channel | What to do | Why it matters |
|---|---|---|
| **GitHub Marketplace (Actions category)** | List `skillattest` as an Action from this repo. Needs: logo tile, description, 1-sentence value prop, link to demo GIF. Free. | This is where CI users discover actions. SkillAttest's primary interface *is* a GitHub Action — listing it is table stakes and takes ~an hour. |
| **PyPI** | `python -m build && twine upload` (or trusted publishing from CI). Then `pipx install skillattest` works. | `pip install skillattest` is what CLI users, agents and CI pipelines expect. PyPI page + project URLs drive steady organic traffic. Also publish to Homebrew via a tap or `pipx` recipe mention. |

### Tier 2 — the skill ecosystem directories (highest intent users)

| Channel | What to do |
|---|---|
| **awesome-claude-code / awesome-claude-skills / awesome-agent-skills lists** | Open PRs adding SkillAttest under a "security / certification" section. These lists are the de-facto discovery layer for the ecosystem and convert extremely well. |
| **awesome-mcp / MCP registries (Smithery, Glama, PulseMCP)** | SkillAttest certifies MCP servers too (`mcp-server` format) — list it as a security tool in MCP registries where MCP builders hang out. |
| **Claude Plugin / skills marketplaces** | Once a marketplace.json-based community marketplace gains traction, offer SkillAttest as the badge provider (see monetization §3.4). |
| **GitHub topics + README SEO** | Set repo topics: `agent-skills`, `claude`, `mcp`, `security`, `ci-cd`, `code-signing`, `supply-chain`. The pilot report doubles as SEO link-bait: "we certified 2,138 skills and here is what we found." |

### Tier 3 — launch-day amplification (one-shot, high reach)

1. **Show HN** ("Show HN: SkillAttest – CI and trust layer for AI agent skills"). Lead with the pilot findings — concrete data beats product pitches on HN.
2. **Reddit**: r/ClaudeAI, r/LocalLLaMA, r/mcp, r/devops — tailored posts (security angle for devops, badge angle for skill authors).
3. **X/LinkedIn build-in-public**: thread the pilot numbers (3,331 high findings across 2,138 skills; 62% hide in docs) with badge screenshots.
4. **Community Discords**: Anthropic/Claude community, Vercel community, MCP server — share the pilot report, not a sales pitch.
5. **Dev.to / blog post**: "How to know if an agent skill is safe before you install it" — evergreen SEO piece linking to the Action.

### Tier 4 — credibility builders

- Publish the **"State of Agent Skill Security"** report quarterly from pilot data (first edition already exists — polish `REALWORLD_PILOT.md` into a public artifact with charts).
- Get SkillAttest used by **2–3 flagship skill repos** (offer free certify workflows to popular authors; a green badge on a 1k-star repo is the best ad).
- **GitHub Sponsors / Open Collective** button from day one (see §3.1).

---

## 3. Every feasible way to make money (ordered by realism)

### 3.1 Sponsorships — week 1 (revenue: $100–1,500/mo after traction)
Zero friction: `FUNDING.yml` (GitHub Sponsors, Open Collective, ko-fi). Companies
whose businesses depend on trustworthy skills (agencies shipping Claude/agent
skills to clients) sponsor tools they rely on. Realistic for a solo maintainer
once stars > ~1k and 2+ companies depend on it.

### 3.2 Services & custom work — month 1–3 (revenue: $75–200/h)
The classic open-source monetization: paid integrations, custom rule packs
("ST-SEC enterprise pack" for a company's internal stack), audits of internal
skill marketplaces, support contracts. SkillAttest's issuer model is designed for
this: enterprises pay you to run *their* issuer, write *their* policy rules,
and tune `--fail-on` to their risk appetite. Highest immediate $ per hour; does
not scale, but funds development while the brand builds.

### 3.3 Paid certification for skill authors — month 3–6 (revenue: $9–49/skill)
Think **code-signing certificates for skills** (OV/EV model): authors of
commercial skills pay for a *signed, issuer-attested* certificate with their
identity verified (domain email, GitHub OIDC, optionally manual review at the
EV tier). Free self-signed certs remain available forever — what you sell is
the *issuer brand*, the same way Let's Encrypt is free but OV/EV certs are not.
Prerequisites: a public verification portal (static site + API, roadmap item)
and issuer credibility — which the pilot report starts building.

### 3.4 Hosted registry & verification API (SaaS) — month 6–12 (revenue: usage-based)
The CLI stays free and offline forever; sell the hosted layer:
- **Verification API**: `GET /verify/{cert-id}` — OEmbed badge endpoint, badge
  CDN with click-through analytics, certificate lookup, revocation status.
- **Publisher dashboards**: track certified versions, drift alerts when a
  skill's `computedHash` changes after certification.
- **Org features**: team issuers, private registries, policy-as-code, SSO.
Pricing shape: free tier (100 verifies/mo) → $29–99/mo publisher → custom org.
This is the main scalable business; every listing in §2 feeds it.

### 3.5 Enterprise self-hosted license — year 1+ (revenue: $10–50k/yr/deal)
Skill marketplaces inside enterprises (banks, consultancies rolling out
internal agent skill portals) need SkillAttest *inside their perimeter*: on-prem
issuer with HSM-backed keys, air-gapped operation (already offline-first),
compliance reports, SLA. Sell an enterprise license + support. The custom
license already reserves the right to dual-license; keep the community edition
permissive and sell the enterprise add-ons (HSM, SSO, audit logs, SLA).

### 3.6 Marketplace rev-share — opportunistic
If/when you operate (or power) a marketplace of certified skills: take 5–15%
on paid skills, or charge marketplaces for certification-API access so they can
show "SkillAttest-certified" as a listing filter. Only viable after the badge is
widely recognized — park it.

### 3.7 Grants & bounties — opportunistic ($5–50k)
Security-relevant open infrastructure is fundable: NLnet/NGI, GitHub Security
Fund, Anthropic ecosystem programs, and corporate security bounties for
supply-chain tooling. The pilot report is the grant application.

### 3.8 Data products — opportunistic
Quarterly "State of Agent Skill Security" reports: free edition for reach,
sponsored/deep-dive editions for vendors in the space. Requires scale first.

### What NOT to do
- **Do not paywall the CLI, rules, or badges.** Open detection + open badges are
  what make the trust layer a standard; monetize the *attestation brand* and the
  *hosted convenience*, not the scanner.
- **Do not sell data about scanned skills.** One leak of that trust kills the
  entire position.
- **Do not rush a SaaS before the badge is recognized.** Trust products grow
  through adoption first, extraction later.

---

## 4. 90-day plan

| Phase | Actions | Success metric |
|---|---|---|
| Days 1–14 | PyPI + GitHub Marketplace listing, awesome-list PRs, FUNDING.yml, landing page, demo GIF | 150+ stars, first 5 external Action uses |
| Days 15–45 | Show HN / Reddit / X launch around pilot report; onboard 3 flagship repos with free certify workflows | 1k+ stars, 50+ certified repos, first sponsors |
| Days 46–90 | Verification portal (static) + verify API MVP; announce paid author certification waitlist; first services deal | 10+ waitlist signups, first $1k total revenue |
| Day 90+ | Hosted registry beta, enterprise conversations, grant applications | Recurring revenue ≥ $500/mo |

**North-star metric:** number of repos showing a SkillAttest badge in their
README. Every monetization path above is downstream of that number.
