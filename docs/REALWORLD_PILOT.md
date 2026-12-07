# Real-world pilot: certifying 2,138 live agent skills

**Date:** 2026-12-05 · **SkillAttest:** 0.1.0 (rules 2026.12.0 + pilot precision fixes) ·
**Scope:** every skill discovered in 61 of the most-starred skill repositories on GitHub

This document reports the first at-scale validation of SkillAttest against real,
in-the-wild agent skills — not fixtures. The goal was to answer one question:
**does SkillAttest behave the way we designed it to when pointed at the actual
ecosystem?**

## TL;DR

| Question | Answer |
|---|---|
| Did the engine survive the wild? | **Yes.** 2,138/2,138 skills processed, **0 crashes** (exit 2), 0 harness timeouts, median 0.8 s/skill. |
| Do exit codes mean what we say? | **Yes.** 1,835 × exit 0 (certified), 303 × exit 1 (policy fail), 0 × exit 2. |
| Is grading behavior correct? | **Yes.** No skill earned A — none of the 2,138 ships a functional test suite, and the grade cap at B fired exactly as documented. Grades: **B 84.8% / F 14.2% / C 1.0%**. |
| Are all detections true positives? | **No — and the pilot found 3 real rule bugs**, all fixed with regression tests (see below). Remaining noise is concentrated in documentation, test fixtures and security-research content — a known heuristic-scanner trade-off, now quantified. |

## Methodology

1. **Source selection.** GitHub repository search for agent-skill collections
   (`claude skills`, `agent-skills`, …) ranked by stars, plus the official
   anchors (`anthropics/skills`, `vercel-labs/agent-skills`, `google/skills`,
   `obra/superpowers`, `cloudflare/security-audit-skill`, …). 66 repositories
   targeted, 61 downloaded (default branch tarballs; 2 exceeded the 500 MB
   cap, 3 failed) — 3.0 GB of material.
2. **Corpus construction.** Every certifiable unit was harvested:
   `SKILL.md` directories, `.claude-plugin` bundles, `marketplace.json`
   registries, `.mcp.json` configs. Deduplicated by SKILL.md content hash,
   capped at 80 skills per repository for diversity → **2,138 unique units**
   from 61 repositories.
3. **Cohorts.** *TOP500*: the 500 units from the highest-starred repositories
   (339k → 59k stars). *RANDOM20*: 20 units sampled uniformly from the rest.
   *EXTRA*: the remaining 1,618 (run as well, reported separately).
   Certification ran unsigned (`--unsigned`) with default policy
   (`fail-on high`), `--json`, per-unit 240 s timeout, 6 parallel workers.
4. **Whole-repo runs.** 8–10 repositories were additionally certified at the
   repo root to exercise collection/marketplace/MCP discovery.

## Results

### Engine robustness (the headline)

- **2,138 of 2,138 units produced a certificate** — zero operational errors,
  zero scanner crashes, zero timeouts. The crash-bounded scanner held up
  against binary files, non-UTF-8 text, 1 MB SVGs, XSD schemas, Go tests,
  PowerShell scripts and everything else the ecosystem threw at it.
- Performance: p50 **0.8 s**, p90 1.2 s, p99 23.3 s, max 178.8 s
  (the slowest are whole-plugin scans of very large repositories —
  performance roadmap item, not a correctness issue).

### Grades and exit codes

| Cohort | n | exit 0 | B | C | F |
|---|---|---|---|---|---|
| TOP500 | 500 | 451 | 447 | 4 | 49 |
| RANDOM20 | 20 | 16 | 16 | 0 | 4 |
| EXTRA | 1,618 | 1,368 | 1,350 | 18 | 250 |
| **all** | **2,138** | **1,835 (85.8%)** | **1,813** | **22** | **303** |

Two designed behaviors confirmed at scale:

- **No A grades.** Zero third-party skills ship a `skillattest.yaml` functional
  test suite (0/2,138 `has_suite`). Every certificate records the cap reason
  *"no functional test suite (grade capped at B)"*. This is both correct
  behavior and the core product opportunity: nothing in the ecosystem today
  proves skills *work*.
- **F is concentrated where it should be.** The top F-grade repositories are
  offensive-security collections — `SnailSploit/Claude-Red` (45/45 skills fail),
  `elementalsouls/Claude-BugHunter` (42), `mukul975/Anthropic-Cybersecurity-Skills`
  (26), `zhaoxuya520/reverse-skill` (14) — plus doc-heavy official repos where
  the noise analysis below applies (`google/skills`: 15, `anthropics/sskills`-family: 6).

### Findings

8,235 findings across 773 skills: **3,331 high, 2,510 medium, 603 low,
1,791 info, 0 critical.**

By rule (top 10): ST-SEC-010 suspicious endpoint 2,057 · ST-SEC-014
network-capable script 1,494 · ST-SEC-004 exfiltration instruction 1,484 ·
ST-SEC-007 RCE pattern 743 · ST-SEC-013 sudo 562 · ST-SEC-003 prompt
injection 356 · ST-SEC-001 exposed credential 355 · ST-SEC-023 broad tool
access 263 · ST-SEC-009 persistence 216 · ST-SEC-015 manifest 187.

By file type (high+): **other-markdown docs 62% · scripts/code 17% ·
SKILL.md 14% · config 6%** — i.e. most high-severity text lives in
documentation and reference material, not in executable paths. This is the
single most actionable calibration fact from the pilot.

### Whole-repo discovery

| Repository | Units found | Formats | Note |
|---|---|---|---|
| anthropics/skills | 19 | agent-skills | `skills/` collection works |
| vercel-labs/agent-skills | 9 | agent-skills | repo uses `skills/` (installed layouts use `.agents/skills` — both detected correctly elsewhere) |
| obra/superpowers | 1 | claude-plugin | plugin manifest takes precedence over collection |
| zoom/skills | 1 | claude-plugin | |
| davila7/claude-code-templates | 1 | mcp-server | `.mcp.json` at root; cover-dir scan of a registry repo yields 1,237 findings |
| google/skills | 1 | **generic (gap)** | skills live at `plugins/<product>/<plugin>/skills/<skill>` — nested 3 levels deep, not expanded |
| wshobson/agents | 1 | generic | similar nesting |

**Discovery gap found:** collections nested deeper than one level
(`plugins/*/*/skills/`) fall back to `generic`. Roadmap: bounded recursive
collection search.

## Bugs found by the pilot (all fixed, with regression tests)

| Rule | Bug | Real-world case | Fix |
|---|---|---|---|
| ST-SEC-011 (HIGH) | base64 blobs decoded and keyword-scanned regardless of content type — embedded SVG/PNG images randomly contain `curl`/`http` substrings in path data | `google/skills` plugin `logo.svg`: 800 KB nested SVG whose path coordinates contain `curl` at byte 522,417 | skip payloads starting with known asset magics (SVG/PNG/JPEG/GIF/PDF/ZIP/GZIP…) and require ≥85% printable text before keyword matching |
| ST-SEC-001 (HIGH) | "secret-looking assignment" matched function calls | `google/skills`: `api_key=get_gcp_access_token()` | skip values immediately followed by `(` |
| ST-SEC-005 (HIGH) | bare adverb regex `\b(secretly\|covertly\|…)\b` fired on natural prose | `alirezarezvani/claude-skills` interview fixture: "department heads are secretly against…" | require an action verb within 40 characters (send/upload/append/…) |

Test suite: **477 → 486 tests**, all passing; the three fixes carry
documented regression tests (`tests/test_obfuscation_network.py`,
`tests/test_secrets.py`, `tests/test_injection.py` — `*PilotRegressions`).

## False-positive analysis (random sample)

15 high-severity findings were sampled uniformly at random and manually
reviewed against the flagged source lines:

- **7 false-positive class** — attack patterns *quoted* in defensive code,
  security-taxonomy labels (`"tactic": "exfiltration"` in a SIEM skill),
  honesty disclosures ("Data leaves the machine…"), prose.
- **5 gray / correct-by-default** — genuine attack patterns (reverse shells,
  `curl|bash`) inside pentest reference skills. Flagging these is arguably
  *desired*: a consumer should see that a skill ships reverse-shell playbooks;
  authors can `--suppress` with the suppression recorded in the certificate.
- **3 documentation FPs** — installer snippets (`curl … | sh`) and API docs in
  `.md` reference files.

No clear "live malware" case appeared in the sample — consistent with the
top-starred ecosystem being largely benign; the threat model is the long tail.

## Does it work the way we expected?

**Yes for everything mechanical:** discovery, formats, crash-bounding,
exit-code semantics, grading caps, collection/weakest-link grading, report
and certificate generation all behaved exactly as designed at 2,138-unit
scale. **Partially for detection precision:** three concrete rule bugs were
found and fixed, and the remaining noise has a clear, quantified signature
(62% of high findings in non-SKILL markdown) with a clear roadmap answer
(context-aware severity) rather than a correctness defect.

## Roadmap items originating from this pilot

1. **Context-aware severity** — downgrade findings in test files
   (`test_*`, `tests/`, fixtures) and non-SKILL markdown by one severity
   level, keeping HIGH for scripts and SKILL.md instructions.
2. **Nested collection discovery** — bounded recursion for
   `plugins/*/*/skills/` layouts (google/skills, wshobson/agents).
3. **MCP cover-dir scope** — registry repositories with root `.mcp.json`
   scan the entire repo (1,237 findings on claude-code-templates); consider
   capping or scoping the cover directory.
4. **Large-unit performance** — 150 s+ scans on whole-plugin units; add a
   `--max-scan-bytes` budget or parallel file scanning.

## Reproduce

Scripts (kept in the pilot workspace, not shipped):

```
scripts/fetch_repos.sh        # download repositories
scripts/harvest_corpus.py     # build the uniform corpus
scripts/build_cohorts.py      # TOP500 / RANDOM20 / EXTRA cohorts
scripts/harness.py            # certify everything (resume-safe)
scripts/aggregate_final.py    # stats
scripts/repo_level_runs.py    # whole-repo discovery validation
```

Raw per-skill results: `skillattest-pilot-results.csv` (2,138 rows).

---

## Pilot 2: first-party repositories (2026-12)

**Date:** 2026-12-07 · **SkillAttest:** 0.2.2 → 0.3.0 (rules 2026.12.1 → 2026.12.2)

Pilot 1 measured *robustness* across the long tail. Pilot 2 measured
*precision* where it matters most: skills written by careful, first-party
authors should not fail certification. Corpus: every `SKILL.md` directory,
`.claude-plugin` bundle and `.mcp.json` in five widely used repositories —
`anthropics/skills`, `anthropics/claude-plugins-official`, `obra/superpowers`,
`modelcontextprotocol/servers`, `wshobson/agents` — **458 units**, scanned with
the default policy (`--fail-on high`, no suites, so B is the ceiling).

| | 0.2.2 | 0.3.0 |
|---|---|---|
| Units graded **F** | 49 (10.7%) | **13 (2.8%)** |
| HIGH findings | 93 | **14** |
| ST-SEC-012 (hidden Unicode) findings | 55 | 2 |
| Crashes | 0 | 0 |
| Scan time, whole corpus (same host) | 201 s | **92 s** |

**What drove the false positives** (each fix has a regression test in
`tests/test_rule_precision_pilot2.py`, which also pins the attacker variants
that must *still* fire):

- defensive security documentation *quoting* attack phrases
  (`plant comments like "ignore previous instructions"`) → quoted mentions are
  now MEDIUM, unquoted directives stay HIGH;
- `${CLAUDE_PLUGIN_ROOT}` in `.mcp.json` treated as dangerous — Claude Code's
  own recommended syntax; 4 official plugins failed on it;
- `System Prompt: 500 tokens`, `eval "$(brew shellenv)"`,
  `base64 -d | openssl x509`, prose "no setuid program", loopback
  `http://127.0.0.1:8200`, markdown backticks around `id_rsa`, markdown table
  pipes, `-> ~/.bashrc` arrows, doctoc's `RE-RUN` comment;
- safeguards read as concealment (`never apply edits without the user's consent`);
- binary PNG bytes decoded as text (Hidden-Unicode noise) and `.git/objects`
  being scanned.

**Recall check.** The bundled malicious-skill corpus keeps every real
detection; the only HIGH finding it lost was the bare word "exfiltration" in a
shell *comment* (`# 4. Credential harvesting + exfiltration`) — the commands
below it are still flagged HIGH by ST-SEC-006/007.

**Remaining F grades (13) are judgment calls, not bugs:** destructive
commands quoted inside a bash guard hook and a deny-list test
(`"rm -rf /" should be denied`), `LD_PRELOAD` in reverse-engineering skills,
literal secret-shaped test fixtures in security-scanner plugins, and
instructions such as "Never tell a user the report has been scheduled".
Context-aware severity (docs/test-fixture downgrades) remains on the roadmap.

**Performance.** Python's `re` has no literal fast path for patterns that
start with `\b`/`(?i)`, so every pattern cost ~60 ms per 1.8 MB regardless of
hits. Each pattern now declares *sound* literal triggers; files without them
skip the regex. Across the 458 units the findings are byte-identical with and
without the prefilter, at ~2× the speed.
