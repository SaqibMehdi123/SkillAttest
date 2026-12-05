# Naming & availability audit

**Date:** 2026-12-05 · **Decision:** rename **SkillCert → SkillAttest** (released as v0.2.0)

This document records why the project was renamed, how every relevant platform
was checked, which candidate names were rejected and why, and the checklist
that locks the new name down everywhere before launch.

---

## 1. What happened

The first PyPI upload was rejected: the name `skillcert` is already used (or
reserved) by another party. Two PyPI rules matter here:

1. **Names are first-come and permanent.** Even if a project is deleted or its
   files are removed, the name stays reserved forever and can never be
   registered by anyone else.
2. **The public API cannot tell you this.** `https://pypi.org/pypi/skillcert/json`
   returns 404 as if the name were free, but the upload is refused anyway.
   Only the actual upload attempt is conclusive.

Beyond PyPI, the old name had two more problems:

- A **GitHub organization named `SkillCert`** already exists
  (`github.com/SkillCert` — an active certification platform with several
  repositories).
- Several **training businesses** operate under the brand (skillcert.academy,
  SkillCert Global, skill-cert.com, Skillcert Consultancy). For a product whose
  entire purpose is *being the trusted name on a certificate*, sharing a name
  with unrelated certification companies is a long-term liability.

## 2. How each platform was checked (re-run anytime)

| Platform | Check | How to read it |
| --- | --- | --- |
| PyPI | `curl -sL -o /dev/null -w '%{http_code}' https://pypi.org/pypi/<name>/json` | 200 = taken; 404 = *appears* free (only the upload is proof) |
| npm | `curl -s -o /dev/null -w '%{http_code}' https://registry.npmjs.org/<name>` | 404 = free |
| GitHub user/org handle | `curl -s -o /dev/null -w '%{http_code}' https://github.com/<name>` | 404 = free |
| GitHub repositories | search `<name> in:name` on github.com | repos are namespaced (no hard conflict) — the real question is *active competitors in the same space* |
| GitHub Marketplace | search `github.com/marketplace?query=<name>` | listing names must be unique across Marketplace |
| Docker Hub | `curl -s -o /dev/null -w '%{http_code}' https://hub.docker.com/v2/users/<name>/` | 404 = free |
| Domains | RDAP `https://rdap.org/domain/<domain>` plus a DNS lookup | 200 / resolves = registered |
| Brand / trademark | web-search the exact name in quotes | screening only — not legal advice |

## 3. The audit (2026-12-05)

| Candidate | PyPI | npm | GH handle | What killed or confirmed it |
| --- | --- | --- | --- | --- |
| `skillcert` (old) | **blocked** | — | org taken | PyPI refusal + SkillCert org + training companies |
| `skillseal` | taken | taken | taken | `getskillseal/skillseal` ("your seal of approval") and `pespinel/SkillSeal` — direct competitors |
| `skillsign` | free | free | free | **rejected anyway:** `skillsign.ai` and `bruk-io/skillsign` (Sigstore signing for SKILL.md) are active direct competitors |
| `skillguard` | — | — | — | `skillguard.ai` — signed trust evidence for skills, plus an arXiv permission-framework paper |
| `skillproof` | — | taken | taken | SkillProof (UK workforce-compliance software) |
| `skillstamp` | free | — | taken | `skillstamp.io` platform, `skillstamp.eu`, SKILLSTAMP LTD (UK) |
| `skillnotary` | free | free | free | `liyixuan201211/skillnotary` — lockfile/provenance/capability policy for agent skills |
| `veriskill` | free | free | taken | arXiv framework + India hiring platform + registered .com/.io |
| `skilltrust` | free | free | taken | `qybaihe/SkillTrust` (permission governance) + `ZalaVijaysinh/skilltrust` (trust scores) |
| `skillmark` | free | taken | taken | `claudekit/skillmark` (benchmarking platform) + `michellepellon/skillmark` (CI linter/scorer) |
| `skillverify` | taken | — | — | registered by someone else |
| `agentcert`, `agentseal` | taken | — | — | registered by someone else |
| **`skillattest`** | **free** | **free** | **free** | Docker Hub free; `skillattest.io` / `.dev` unregistered; the only same-name artifact anywhere is one dormant 0-star hobby repo — **chosen** |
| `skillclear` | free | free | free | clean everywhere — kept as runner-up in reserve |

`skillattest.com` is registered by a third party (parked); `.io` and `.dev` are
free. A `.com` is not required for a developer CLI — `.io`/`.dev` is the norm.

### Why "attest"

- **It is the industry word** for what this tool produces: signed, verifiable
  evidence (Sigstore attestations, in-toto provenance, SLSA). Security
  engineers read "SkillAttest" and immediately know the category.
- **It differentiates.** The space is filling with *scanners* (skillscan,
  snyk/agent-scan, Bitdefender, NVIDIA SkillSpector, Gen Digital, swarms
  SkillScanner). SkillAttest is the *attestation layer* — scan **plus**
  sandboxed functional testing **plus** an Ed25519-signed certificate that
  verifies offline. The name carries that difference.
- **It was free on every platform checked** — one of only two candidates with
  zero active collisions.

## 4. Competitor snapshot (why speed matters)

The 2026 skill-security space is already crowded — every obvious name had an
occupant:

- **skillguard.ai** — scans skills, applies policy, produces signed trust evidence.
- **getskillseal/skillseal** — self-verifying agent skills, "your seal of approval".
- **skillsign.ai**, **bruk-io/skillsign** — Sigstore keyless signing of SKILL.md.
- **claudekit/skillmark**, **michellepellon/skillmark** — benchmarking / CI linting.
- **qybaihe/SkillTrust**, **ZalaVijaysinh/skilltrust** — permission governance, trust scores.
- **liyixuan201211/skillnotary** — lockfile + provenance + capability policy.
- Vendor scanners: **snyk/agent-scan**, **Bitdefender Agent Skill Scanner**,
  **NVIDIA SkillSpector**, **Gen Digital Skill Scanner**, **swarms
  SkillScanner**, **skillscan-security** (PyPI).

Most are scanners or signers; none combines 6-format discovery + sandboxed
functional testing + signed certificates + offline verification + real-world
validation (2,138 skills). Publishing fast and locking the name is a strategic
task, not a cosmetic one.

## 5. What the rename changed

| Thing | Before | After |
| --- | --- | --- |
| PyPI package / CLI | `skillcert` | `skillattest` |
| Config file | `skillcert.yaml` | `skillattest.yaml` |
| Output directory | `.skillcert/` | `.skillattest/` |
| Environment prefix | `SKILLCERT_*` | `SKILLATTEST_*` |
| Repository | `SaqibMehdi123/SkillCert` | `SaqibMehdi123/SkillAttest` |
| SARIF tool name, badges, docs | SkillCert | SkillAttest |

Old repository links redirect automatically. If you cloned before the rename:

```bash
git remote set-url origin https://github.com/SaqibMehdi123/SkillAttest.git
```

There were no external users at rename time, so nothing else needs migration.

## 6. Day-1 reservation checklist (before announcing anything)

- [ ] **Publish 0.2.0 to PyPI** — this *locks* `skillattest` forever (steps below).
- [ ] **Buy `skillattest.io` and `skillattest.dev`** (≈ $20–40/yr total) — even
      if they only redirect to the GitHub repo for now.
- [ ] **Register the X/Twitter handle `@skillattest`** — needed for launch
      posts; registering early prevents impersonation.
- [ ] **Create the Docker Hub user `skillattest`** — before the first sandbox
      image push.
- [ ] *(optional, later)* GitHub org `skillattest` + repo transfer for a
      cleaner `github.com/skillattest/skillattest` URL — handle verified
      available.
- [ ] *(when an npm package actually ships)* register npm `skillattest` —
      don't squat names you don't use.
- [ ] GitHub Marketplace listing name ("SkillAttest Certify") is checked for
      uniqueness at submission time — no action possible earlier.

## 7. Publishing 0.2.0 to PyPI (exact steps)

Automated (recommended — `.github/workflows/publish.yml` is included):

1. PyPI account: verify email, enable 2FA, create an API token at
   *pypi.org/manage/account/token/* (scope: entire account).
2. GitHub → repo → **Settings → Secrets and variables → Actions** → new
   repository secret `PYPI_API_TOKEN` = the token.
3. GitHub → **Releases → Draft a new release** → tag `v0.2.0` on `main`,
   title `v0.2.0`, notes from `docs/CHANGELOG.md` → **Publish release**.
4. The workflow builds the sdist + wheel, runs `twine check`, and uploads.
   Watch it under the *Actions* tab; the package appears within a minute.

Manual alternative:

```bash
rm -rf dist build                       # old skillcert-named builds must go
pip install --upgrade build twine
python -m build
twine upload dist/*                     # username: __token__  password: <API token>
```

> If PyPI ever refuses a name that looks free, it is reserved (deleted projects
> keep their names forever). Pick another name — negotiating a transfer is slow
> and rarely works.
