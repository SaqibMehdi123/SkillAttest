# The monetization playbook: step-by-step instructions for making money with SkillAttest

This is the executable version of the strategy in [GO_TO_MARKET.md](GO_TO_MARKET.md). Every stage has: what to build, exact steps, what to say, and what money to expect. Work the stages **in order** — each one funds and de-risks the next.

---

## The money model in one picture

```text
FREE FOREVER (the moat)          PAID (the business)
─────────────────────────        ─────────────────────────────────
CLI · rules · badges · CI        1. Sponsorships        (week 1+)
   ▼ builds the standard         2. Services            (month 1+)
More skills wearing badges  ──▶  3. Author certification (month 3+)
   ▼ builds the brand            4. Hosted SaaS          (month 6+)
   ▼ builds the trust            5. Enterprise licenses  (year 1+)
```

You never charge for scanning or badges. You charge for **your issuer brand** (certification), **convenience** (hosted verification, dashboards), and **seriousness** (enterprise deployment). The free core is what makes the paid layers valuable.

**The one law:** never do anything that makes people doubt the tool's honesty. No pay-to-pass grades, no selling scan data, no secret rules for paying customers only.

---

## Stage 1 — Sponsorships (start week 1, expect $0–500/mo by month 3)

The easiest money: people who find the tool useful pay you to keep building it.

**Setup (one hour):**

1. GitHub → Settings → Sponsors → "Get sponsored". Set up your profile with a one-liner ("I build the trust layer for AI agent skills") and goals.
2. Create tiers: **$5/mo "Backer"** (name in CHANGELOG supporters), **$25/mo "Supporter"** (+ priority issue triage), **$100/mo "Advocate"** (+ early access to rule packs, your logo on the docs homepage).
3. Add `.github/FUNDING.yml`:
   ```yaml
   github: SaqibMehdi123
   ```
4. Add one line to the README, under Contributing: "Support development on GitHub Sponsors" (with your sponsors URL).
5. Also register on **Open Collective** later if the project gets momentum — companies find it easier to sponsor through OC (invoices etc.).

**How to actually get sponsors (the part nobody tells you):**

- Companies sponsor tools **they depend on in production**. Every time someone's CI breaks and SkillAttest catches it, that's a sponsor lead. Watch for: companies whose employees open thoughtful issues; agencies shipping skills to clients.
- The ask (send when someone is clearly relying on it, e.g., after you fix their issue):
  > "Glad this unblocked you! If SkillAttest has become part of your workflow, a sponsorship keeps the roadmap moving — and supporters get priority triage. No pressure either way: the tool stays free."
- After you have 2–3k stars and real adoption, one warm post per quarter is enough: "SkillAttest now certifies N skills across M orgs. If your company depends on it, sponsorships fund the verification portal and the quarterly security reports."

**Realistic numbers:** 1 sponsor ≈ $10–25/mo early on. 5–15 sponsors by month 3–6 = **$100–400/mo**. It funds coffee and hosting, not salary. Its real job is proving people will pay *anything* for trust.

---

## Stage 2 — Services & custom work (start month 1, expect $75–200/h)

While the brand is small, sell your **expertise at the tool you wrote**. This is the fastest path to real money and it teaches you what enterprises actually need — market research that pays you.

**The productized menu (keep it to three things):**

| Offer | What it is | Price |
| --- | --- | --- |
| **Marketplace certification setup** | Wire SkillAttest into their CI, custom `--fail-on` policy, badge in README, key management walkthrough | $500–1,500 flat, 1–2 days |
| **Custom rule pack** | ST-SEC rules for their internal stack (e.g., "flag skills that touch our billing S3 buckets") | $1,000–3,000 flat |
| **Skills security audit** | You run certification across their internal skill corpus + write a findings report + remediation session | $2,000–5,000 per engagement |

**Where the buyers are:**

1. **Consultancies and agencies** shipping agent skills to clients (they need to *prove* safety to clients — your certificate is their deliverable).
2. **Companies with internal skill marketplaces** (they run a private repo of skills for their teams — they need policy, not a product).
3. **Skill platform startups** (they want certification as a feature; your license requires them to pay — that's by design).

**The outreach email (customize the bracket parts, send 5/week):**

> Subject: certification for [company]'s agent skills
>
> Hi [name] — I built SkillAttest, an open trust layer for AI agent skills (2,000+ real skills certified, used in CI via a GitHub Action). I noticed [specific observation: your team publishes skills / your marketplace lists third-party skills].
>
> Two things I do for teams like yours:
> 1. Set up CI certification so every skill ships with a signed certificate + badge (flat $X, takes a day).
> 2. Write custom security rules for your stack, so your policy — not a generic one — decides what passes.
>
> Worth a 20-minute call? If not: the tool itself is free, `pip install skillattest`.

**How to price without flinching:** quote the *outcome*, not the hours ("certification wired into your CI, done in 2 days, $1,000"). First two clients can be half price in exchange for a testimonial and permission to name them.

**Realistic numbers:** 1 deal/month at $1–3k = **$1–3k/mo**. This is your bootstrapping runway. It does not scale — that's fine, it's not supposed to.

---

## Stage 3 — Paid author certification (start month 3–6, expect $9–49 per skill)

This is the **OV/EV code-signing model**, and it's your strongest product: free self-signed certificates stay forever; what you sell is *your issuer key* — certificates signed by SkillAttest after verifying the author's identity.

Why people buy it: a self-signed cert says "the author checked it". A SkillAttest-issued cert says "a neutral third party checked the content *and* knows who the author is". Marketplaces and consumers trust the second one more — same reason EV TLS certs exist.

**The levels:**

| Tier | What's verified | Price | Turnaround |
| --- | --- | --- | --- |
| **Domain** | Control of the repo + domain email | $9/skill | instant, automated |
| **Verified Author** | + GitHub OIDC identity, 30-day history, no policy violations | $29/skill | 24h automated |
| **Reviewed** | + a human reviews the skill's permissions and network behavior | $99/skill | 3–5 days |

**Steps to launch:**

1. **Waitlist first** (no building before demand): add a form link to the README and portal — "SkillAttest-issued certificates, coming soon; join the waitlist". Need ~20 signups.
2. Build the **issuer service** (small!): a GitHub Action workflow in *your* repo — author opens a PR to `skillattest-registry` with their certificate request + fee receipt; CI re-runs certification with your key; you merge; their cert gets your signature + a registry entry. Start fully manual for the first 10 (Stripe link + you running the command); automate after.
3. **Publish the issuer key fingerprint** prominently (docs + portal) so consumers can pin it: `--pubkey skillattest-issuer.pub`.
4. **Revocation**: publish a tiny `revocations.json` (cert IDs + reasons) that `skillattest verify --online` (or the portal) checks. Revocation is what makes issuance *resellable* — you're selling accountability.

**Realistic numbers:** 20–50 paid certs/month by month 6–9 at an average $25 = **$500–1,250/mo**. Small but compounding: every issued cert is a visible brand placement in someone's README.

---

## Stage 4 — Hosted verification SaaS (start month 6–12, expect $0→2k MRR in first 6 months)

The CLI stays offline-first forever. The hosted layer sells **convenience to publishers and orgs**.

**MVP scope (keep it boring):**

- `GET /verify/{certificate-id}` — renders the certificate (grade, issuer, expiry, revocation status) — powers clickable badges.
- Badge CDN: `badge.skillattest.dev/cert/{id}.svg` that updates with the cert (no more stale badges).
- Publisher dashboard: your certified skills, expiry alerts, drift alerts (hash changed since certification).
- Org features: team issuer keys, policy-as-code, SSO.

**Pricing:**

| Plan | Includes | Price |
| --- | --- | --- |
| Free | 100 verification lookups/mo, static badges | $0 |
| Publisher | Unlimited badges + dashboard + drift alerts | $19/mo |
| Team | 5 seats, org issuers, policy templates, priority support | $99/mo |
| Org | SSO, audit log, SLA | $499+/mo |

**Costs:** a static-ish verification API + CDN fits in a $20–50/mo VPS + Cloudflare until ~100k lookups/mo. The SaaS is downstream of adoption, so don't build it before the portal and badges are widely used.

**Realistic numbers:** 3% of active publishers converting at ~$30 avg = **$500–2k MRR** in the first 6 months post-launch, growing with the badge count.

---

## Stage 5 — Enterprise self-hosted licenses (year 1+, $10–50k/deal)

Banks, consultancies and platform companies will want SkillAttest **inside their perimeter**: their own issuer with HSM-backed keys, air-gapped operation (you're already offline-first — this was designed for), compliance reports, SLA. Your source-available license already requires them to buy a commercial license to redistribute or embed — this stage is simply *selling that license*.

**How these deals happen:** they find you (content + reports + badges), ask "can we run this internally at scale", and you say yes with a quote: $10–50k/yr depending on size, plus 20%/yr support. You'll need: a real commercial license template (a lawyer, ~$1–2k once), an invoicing entity, and patience — enterprise cycles run 3–9 months. **Do not build anything bespoke before a signed order.**

---

## Bonus tracks

**Grants ($5–50k):** security infrastructure is fundable. Best fits: NLnet/NGI (open internet infrastructure — you're a supply-chain trust tool, fits well), GitHub Security Fund, corporate security-bounty programs. Your application is 80% written: the pilot report + README. Budget a week per application.

**Data reports:** the quarterly "State of Agent Skill Security" report is free for reach; once it has an audience, vendors will pay $2–5k for sponsored deep-dive editions. Only after the report has real readers.

**Marketplace rev-share:** if you ever operate (or power) a marketplace of certified skills, take 5–15% on paid skills or charge marketplaces for certification-API access. Park this until the badge is a household name in the ecosystem.

---

## The revenue timeline (conservative / base / good)

| When | Conservative | Base | Good |
| --- | --- | --- | --- |
| Month 3 | $50/mo (sponsors) | $300/mo (sponsors + 1 service deal) | $1.5k/mo (2 deals) |
| Month 6 | $150/mo | $800/mo (sponsors + deals + first certs) | $3k/mo |
| Month 12 | $300/mo | $2.5k/mo (+ SaaS MRR) | $8k/mo (+ SaaS + enterprise) |
| Year 2 | $500/mo | $6k/mo | $20k+/mo (2–3 enterprise deals) |

The base case is a serious side business in year one; the good case is a company. The difference between them is almost entirely **how many repos wear the badge** — which is why the free core stays free and excellent.

---

## The rules (read monthly)

1. The CLI, rules and badges stay free and open. Forever.
2. No pay-for-grade. Ever. The day money changes a grade is the day the product dies.
3. Never sell or leak data about scanned skills.
4. One monetization stage at a time — don't run stage 3 before the waitlist proves demand.
5. Every quarter, ask: "would a skeptical security engineer still call this neutral?" If no, stop and fix.
