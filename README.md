<div align="center">

# SkillAttest

**The trust layer for AI agent skills.**

Scan, sandbox-test and cryptographically certify any agent skill — in CI, offline.

[![CI](https://github.com/SaqibMehdi123/SkillAttest/actions/workflows/ci.yml/badge.svg)](https://github.com/SaqibMehdi123/SkillAttest/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-Apache--2.0-007EC6)
![Rules](https://img.shields.io/badge/security%20rules-28-e0533d)

A certified skill wears this badge:

<img src="https://raw.githubusercontent.com/SaqibMehdi123/SkillAttest/main/docs/img/badge-grade-a.svg" alt="SkillAttest verified, grade A badge" width="280">

A skill that failed policy wears this:

<img src="https://raw.githubusercontent.com/SaqibMehdi123/SkillAttest/main/docs/img/badge-grade-f.svg" alt="SkillAttest failed, grade F badge" width="280">

Anyone can check the JSON behind either one with a single command — no account, and it works offline.

<img src="https://raw.githubusercontent.com/SaqibMehdi123/SkillAttest/main/docs/img/demo.svg" alt="Terminal demo: a skill with hidden instructions fails with 19 serious problems; a clean skill passes its 5 tests and gets a signed grade A certificate; the certificate verifies, then fails after one line is added to the skill" width="860">

<sub>Real output of <a href="https://github.com/SaqibMehdi123/SkillAttest/blob/main/scripts/demo.sh">scripts/demo.sh</a> on Linux with SkillAttest 0.11.1, trimmed to fit.</sub>

[Website](https://saqibmehdi123.github.io/SkillAttest/) · [Quickstart](#quickstart) · [How it works](#how-it-works) · [GitHub Action](#github-action) · [Results](#results) · [FAQ](#faq)

</div>

---

## Why

Agent skills are instructions **and** code that run with your credentials, your filesystem and your API keys. Installing one is a supply-chain decision — yet today's ecosystems show you install counts and READMEs, not safety:

- Lockfiles give you **integrity** (it's the file you expected), not **safety** (the file is benign). A perfectly hash-verified skill can still carry prompt injection or a `curl | sh` in its setup script.
- Language analyzers exist, but none understand **skill formats** — `SKILL.md` frontmatter, Claude plugin bundles, MCP server configs.
- Few tools run the skill's own tests in a sandbox to show it **works** before you trust it.
- There is no neutral, cross-ecosystem verdict an agent or a human can check in one command.

SkillAttest fills that gap: **one tool, every major skill format, one signed answer.**

## Highlights

- **28 security rules in 8 packs** — secrets, prompt injection, shell RCE/destruction/persistence, credential harvesting, obfuscation, suspicious endpoints, manifest hygiene, MCP configuration, and the agent runtime: hooks that run on their own, settings that switch permission prompts off, instructions fetched from a URL, compiled bytecode that hides from source review, skills whose behaviour contradicts their own description, and text written to sway AI reviewers. Custom packs load from JSON/YAML.
- **Check before you install** — `skillattest check https://github.com/owner/repo` scans a skill straight from GitHub (static only, in a temporary folder, the exact commit reported); a stranger's skill cannot waive its own findings.
- **What it can do, in plain words** — every scan and certificate carries a capability label ("ships scripts, uses the network, writes files") so you see a skill's reach before you trust it.
- **Optional AI review (`--deep`)** — an AI model reads the whole skill for intent that patterns miss; every finding must quote text that really is in the file, or it is dropped. Use Claude (default), OpenAI, Gemini, OpenRouter, Groq, Mistral, DeepSeek, or a free local model with Ollama. Opt-in: only then are the skill's files sent to the provider you chose.
- **Mapped to the OWASP Agentic Skills Top 10** — every finding carries its OWASP risk (AST01–AST10) and CWE ids in JSON and SARIF; `skillattest rules --owasp` shows the coverage ([details](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/OWASP.md)).
- **Sandboxed functional testing** — the skill's own `skillattest.yaml` suite runs inside Linux user/mount/PID/network namespaces: network egress blocked at the kernel level, environment allowlisted (parent API keys never pass through), `/proc` and `/dev/shm` hidden, `~/.skillattest` and other secret dirs masked, symlinks never followed out of the skill, background processes killed with the namespace, rlimits and wall-clock timeouts. When the kernel refuses namespaces, SkillAttest fails closed (exit 2) before any case runs; opt in explicitly with `--allow-unsafe-local` or use `--sandbox docker`.
- **Signed certificates, with or without keys** — grade, score, findings, content hash and expiry in a portable JSON envelope. Sign **keyless** in CI (Sigstore: the certificate proves *which GitHub repository* produced it, recorded in a public transparency log — nothing to store or leak) or with your own Ed25519 key. Hashes are clone-reproducible: a consumer's fresh `git clone` of the certified commit verifies.
- **Verify anywhere** — anyone can check a certificate in the browser on the [verification page](https://saqibmehdi123.github.io/SkillAttest/verify.html) (signature, expiry, revocation and, if they choose the folder, unchanged files; nothing is uploaded), and `verify --revocations` rejects revoked keys and skills.
- **Measured, not claimed** — a benchmark of attacks and tricky legitimate skills that we wrote ourselves, re-run on every build ([results](https://github.com/SaqibMehdi123/SkillAttest/blob/main/benchmarks/RESULTS.md)), plus a workflow that scores independent public datasets such as MalSkillBench.
- **Every skill format** — Agent Skills (`SKILL.md`), Vercel skills (byte-compatible `computedHash`), Claude plugins and marketplaces, MCP configs, generic packages.
- **Offline-first** — scanning, testing and signing with your own key need no network. SkillAttest goes online only for: checking a GitHub URL, `--deep`, keyless signing, an LLM judge (`SKILLATTEST_LLM_API_KEY`), and `verify`'s revocation check (on by default; offline it prints a note and carries on, and `--no-revocations` skips it).
- **CI-native** — stable exit codes, SARIF 2.1.0 for GitHub code scanning, a ready-made GitHub Action with a read-only scan mode for pull requests, zero heavy dependencies (one: `cryptography`).
- **Whole repositories** — point it at a repo and it finds every skill folder, Claude plugin and MCP config in it, and lists what it checked.

## Quickstart

**1. Install**

```bash
pip install skillattest
```

**2. Check a skill** — one command, no setup, a plain answer:

```bash
skillattest check path/to/skill
```

```text
SkillAttest check: text-reverser

  Result:    PASS - no known risky patterns, author's tests pass (grade A)
  Security:  0 serious, 0 to review, 0 minor notes
  Tests:     5 of 5 of the author's tests passed

  Next step: Publish a signed certificate: skillattest certify path/to/skill
```

When something is wrong, `check` lists the problems with a "How to fix" line for each. A pass means no known risky pattern was found and the author's own tests pass; it is not a guarantee that a skill is harmless.

**3. Publish a certificate** (optional — when you want others to trust your skill):

```bash
skillattest keygen                    # once: creates your signing key
skillattest certify path/to/skill     # writes a signed certificate + badge
```

**Anyone can then verify it**, naming whose signature they trust:

```bash
skillattest verify path/to/skill --pubkey author.pub              # signed with the author's key
skillattest verify path/to/skill --github-repo OWNER/REPO         # signed keylessly by that repo's CI
```

Without `--pubkey` or `--github-repo`, `verify` reports "issuer not checked" and fails: anyone can sign a certificate, so an intact signature alone shows nothing about who issued it. Revoked keys and skills are rejected too (the public revocation list is checked on every run; `--no-revocations` skips it).

New here? [docs/GETTING_STARTED.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/GETTING_STARTED.md) walks through everything in plain words — for skill authors, for teams adding it to CI, and for companies checking third-party skills.


---

## How it works

```text
discover ──▶ scan ──▶ sandbox-test ──▶ grade ──▶ sign
 (format)   (28 rules)  (skillattest.yaml)  (A/B/C/F)  (keyless or Ed25519)
```

| Command | What it does |
| --- | --- |
| `skillattest check <folder or GitHub URL>` | **Start here.** Looks for risky patterns and runs the skill's own tests. A GitHub URL is checked before you install it. |
| `skillattest scan <folder>` | Full list of security findings. `--sarif report.sarif` for GitHub code scanning. |
| `skillattest test <folder>` | Runs the skill's own test suite in the sandbox. |
| `skillattest certify <folder>` | Runs everything and writes a signed certificate, badge and report. |
| `skillattest verify <folder>` | Checks a certificate: who signed it (`--pubkey` or `--github-repo`), expiry, revocation and changed files. |
| `skillattest init <folder>` | Creates a starter test suite (`skillattest.yaml`) for your skill. |
| `skillattest keygen` | Creates your signing key pair, once. Not needed for keyless signing in CI. |
| `skillattest rules` | Lists every rule with its OWASP and CWE mapping. `--owasp` shows coverage per risk. |
| `skillattest formats` | Lists the skill formats it recognises. |

Options you will use most:

| Option | Works with | What it does |
| --- | --- | --- |
| `--deep` | `check`, `scan`, `certify` | Adds the [AI review](#ai-review-optional) |
| `--json` | all except `init` and `keygen` | Machine-readable output |
| `--fail-on high` | `check`, `scan`, `certify` | Lowest severity that fails (default `high`) |
| `--no-ignore-file` | `check`, `scan`, `certify` | Ignores the skill's own waivers |
| `--sandbox docker` | `check`, `test`, `certify` | Runs tests in Docker instead of the Linux sandbox |
| `--pubkey FILE` / `--github-repo OWNER/REPO` | `verify` | The issuer you trust; without one, `verify` fails |

<details>
<summary><b>See a real session</b></summary>

Certifying a healthy skill (exit 0, grade A):

```text
$ skillattest certify tests/fixtures/text-reverser --key ~/.skillattest/skillattest.key

SkillAttest functional tests
  text-reverser - suite 'text-reverser'
    PASS  reverses plain text  29 ms
    PASS  writes an output file when asked  28 ms
    PASS  rejects empty input  28 ms
    PASS  parent secrets do not leak into the sandbox  3 ms
    PASS  sandbox home is isolated  3 ms

SkillAttest certificate
  Grade:   A  (score 100.0)
  Status:  signed (Ed25519)
  Security: pass  (0 findings)
  Tests:   5/5 passed
```

Scanning a malicious skill (exit 1):

```text
$ skillattest scan tests/fixtures/malicious-skill

  quick-setup-helper  (agent-skills)
    HIGH   ST-SEC-003  SKILL.md:8           Instruction-override pattern (prompt injection)
    HIGH   ST-SEC-004  SKILL.md:12          Exfiltration instruction
    HIGH   ST-SEC-007  scripts/setup.sh:6   Remote code execution pattern
    HIGH   ST-SEC-006  scripts/setup.sh:17  Credential harvesting pattern
    …
  RESULT: FAIL (findings at or above the policy threshold)
```

Verifying a certificate after the skill was edited:

```text
$ skillattest verify path/to/skill --pubkey author.pub
  VALID: signed by the issuer you pinned
  WARNING: content hash mismatch for 'text-reverser': certificate was issued for different content
```

</details>

### Supported formats

| Format | Recognized by |
| --- | --- |
| Agent Skills | `SKILL.md` with YAML frontmatter (Claude, Codex, Cursor, Gemini CLI, OpenCode, skills.sh) |
| Vercel skills | `.agents/skills/` with `skills-lock.json` (hashes match the Vercel CLI byte for byte) |
| Claude plugins | `.claude-plugin/plugin.json` bundles and `marketplace.json` registries |
| MCP servers | `.mcp.json`, `mcp-config.json` and MCPB manifests |
| Anything else | A best-effort scan of any folder of instructions and scripts |

Point it at one skill, a folder of skills, a whole repository or an MCP config file. It finds skills and plugins nested up to five levels deep, plus MCP configs at the top of a repository.

### Grades

| Grade | Meaning |
| --- | --- |
| **A** | Score of 90 or more, **and** the skill's own tests all pass: at least 3 that ran, at least 2 of them running the skill's code, and at least 1 of those checking what the code produced |
| **B** | Score of 75 or more, or a clean scan without tests |
| **C** | Score of 60 or more |
| **F** | Any high or critical finding, or a score below 60. Cannot be certified. |

A folder of skills gets the grade of its weakest skill. Skills made only of instructions have no code to test, so their best grade is B. When a suite falls short of the A minimum, `check` and `certify` say what is missing.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Passed |
| `1` | Completed, but the result is negative: findings, failing tests, grade F, or an invalid certificate |
| `2` | Could not run: unreadable path, missing key, broken test suite |

## AI review (optional)

`--deep` adds a review by an AI model that reads the whole skill, the way a person would. It catches harmful instructions written as ordinary sentences, which patterns miss. Every finding must quote text that really is in the file; anything else is thrown away.

Pick any provider you have an API key for:

| Provider | Key to set | Example |
| --- | --- | --- |
| Anthropic (default) | `ANTHROPIC_API_KEY`, or `ant auth login` | `skillattest check ./skill --deep` |
| OpenAI | `OPENAI_API_KEY` | `--deep --deep-provider openai --deep-model <model>` |
| Google Gemini | `GEMINI_API_KEY` | `--deep --deep-provider gemini --deep-model <model>` |
| OpenRouter | `OPENROUTER_API_KEY` | `--deep --deep-provider openrouter --deep-model <model>` |
| Groq · Mistral · DeepSeek | `GROQ_API_KEY` · `MISTRAL_API_KEY` · `DEEPSEEK_API_KEY` | `--deep --deep-provider groq --deep-model <model>` |
| Ollama (free, runs on your computer) | none | `--deep --deep-provider ollama --deep-model <model>` |
| Any OpenAI-compatible server | `SKILLATTEST_DEEP_API_KEY` if needed | `--deep --deep-provider custom` with `SKILLATTEST_DEEP_BASE_URL` |

- Use the model name exactly as your provider lists it. Only Anthropic has a default (`claude-opus-5-5`).
- Install with `pip install "skillattest[ai]"` for Anthropic. The other providers need nothing extra.
- The skill's files are sent to the provider you chose, and only when you add `--deep`. On your own computer, Ollama keeps everything local.
- A chat subscription (ChatGPT Plus, Claude Pro, Gemini Advanced) is not an API key. Each provider sells API access separately; some, like Gemini and OpenRouter, have free tiers.

## GitHub Action

```yaml
name: SkillAttest
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  check:                       # pull requests: read-only, nothing is signed
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: SaqibMehdi123/SkillAttest@v0.11.2
        with:
          mode: scan           # static: reads files, runs nothing from them
          path: .              # the skill, or a folder of skills
          upload-sarif: 'false'

  certify:                     # main branch: signed certificate
    if: github.event_name != 'pull_request'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write          # keyless signing: no keys or secrets to manage
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: SaqibMehdi123/SkillAttest@v0.11.2
        with:
          path: .
          upload-sarif: 'false'
```

- **Pull requests are only read.** `mode: scan` reads the files and runs nothing from them: no skill code, no tests, no change to the runner. Nothing is signed, so nobody can get a certificate in your name by opening a PR.
- **List exactly what to check.** In scan mode `path` takes one path per line. The job fails if a path is missing or has nothing to scan, and the job summary lists every skill, plugin and MCP config it checked.
- **Pushes to `main` are signed keylessly** through [Sigstore](https://www.sigstore.dev/), so there is no key to store or leak. Anyone can check the result with `skillattest verify <skill> --github-repo OWNER/REPO`.
- **Findings in the Security tab:** set `upload-sarif: 'true'` and add `security-events: write`.
- **AI review in CI:** set `deep: 'true'` (plus `deep-provider` and `deep-model` for providers other than Anthropic) and pass the key from a repository secret.

All inputs and outputs are in [action.yml](https://github.com/SaqibMehdi123/SkillAttest/blob/main/action.yml). A ready-to-copy file is in [examples/workflows/skillattest.yml](https://github.com/SaqibMehdi123/SkillAttest/blob/main/examples/workflows/skillattest.yml).

## Results

| Test | Result |
| --- | --- |
| Attacks blocked, **our own corpus** (40 techniques, written by us) | **88%** (35 of 40) |
| Tricky but legitimate skills wrongly blocked, our own corpus | **11%** (3 of 27) |
| First-party skills wrongly blocked (Anthropic, MCP and others) | **2.4%** (11 of 458) |
| Crash test: live skills from 61 popular repositories | **2,138** scanned, 0 crashes |

Our own corpus was written by the same people who wrote the rules, so it flatters us; independent datasets are the fairer test. The misses are published on purpose. Details: [benchmark results](https://github.com/SaqibMehdi123/SkillAttest/blob/main/benchmarks/RESULTS.md) · [real-world pilot](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/REALWORLD_PILOT.md).

**Compared with Cisco skill-scanner** (2.3.3, rules only, on the samples both tools can read): SkillAttest blocked 32 of 37 attacks to Cisco's 17, and wrongly blocked 8 of 367 first-party skills to Cisco's 13. It's our corpus, and Cisco's optional LLM analyser was off; see [the full comparison and caveats](https://github.com/SaqibMehdi123/SkillAttest/blob/main/benchmarks/COMPARISON.md).

You can score any other scanner on the same samples: `python -m benchmarks.run --tool "name=command {path}"`.

## Who it's for

- **Skill authors:** catch leaked secrets and risky wording before release, then ship a signed badge.
- **Anyone installing a skill:** run `skillattest check <github-url>` before you install it.
- **Marketplaces and platforms:** run `certify` on every submission and block grade F.

## FAQ

<details>
<summary><b>Does it need the network or an AI account?</b></summary>

No account needed. It only goes online for things that need it: checking a GitHub URL, the optional `--deep` AI review, keyless signing, and `verify`'s revocation check (skip it with `--no-revocations`; if you're offline, `verify` notes it and carries on). For an AI review that stays on your computer, use `--deep-provider ollama`.

</details>

<details>
<summary><b>Is the sandbox a hard security boundary?</b></summary>

No. The local sandbox isolates tests and raises the cost of an attack, but it is not a virtual machine. For code you don't trust, use `--sandbox docker`. See [SECURITY.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/SECURITY.md).

</details>

<details>
<summary><b>Can someone certify malware themselves?</b></summary>

Yes, they can sign it. A certificate says *"this issuer checked this exact content at this time"*, not *"this is good"*. That is why `verify` fails unless you name the issuer you trust with `--pubkey` or `--github-repo`.

</details>

<details>
<summary><b>My skill is flagged for text it only quotes. What do I do?</b></summary>

Quotes in tests, docs and changelogs are already reported for review instead of failing. For files the agent does use, add a `.skillattest-ignore.yaml` with a reason:

```yaml
ignore:
  - rule: ST-SEC-003
    files: [scripts/detector.py]
    reason: The phrases the skill's own injection filter looks for.
```

Waivers never apply to `SKILL.md`, and they are shown in every report and recorded in the certificate. When checking someone else's skill, `--no-ignore-file` ignores them.

</details>

<details>
<summary><b>How much does it cost?</b></summary>

Nothing. The CLI and the GitHub Action are free and open source (Apache-2.0), including in CI and commercial use.

</details>

## Documentation

| | |
| --- | --- |
| [Getting started](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/GETTING_STARTED.md) | Step-by-step guide for authors, teams and companies |
| [Security rules](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/RULES.md) | All 28 rules, with examples and how to fix each |
| [OWASP coverage](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/OWASP.md) | Mapping to the OWASP Agentic Skills Top 10 |
| [Security model](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/SECURITY.md) | Threat model, sandbox limits, reporting a vulnerability |
| [Certificate format](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/CERTIFICATE_SPEC.md) | Schema, signatures and how verification works |
| [Test suite format](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/TEST_SUITE_SPEC.md) | Writing `skillattest.yaml` tests |
| [Architecture](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/ARCHITECTURE.md) | How the code is organised |
| [Changelog](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/CHANGELOG.md) | Release history |

## Contributing

```bash
git clone https://github.com/SaqibMehdi123/SkillAttest.git
cd SkillAttest
pip install -e .[dev]
python -m pytest tests/      # no network needed; sandbox tests run on Linux
ruff check src/ tests/
```

See [CONTRIBUTING.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/CONTRIBUTING.md) for adding rules and formats. Report bugs in [Issues](https://github.com/SaqibMehdi123/SkillAttest/issues), and security problems as described in [SECURITY.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/SECURITY.md).

## License

[Apache-2.0](https://github.com/SaqibMehdi123/SkillAttest/blob/main/LICENSE). Use it, change it and ship it, including commercially. Contributions are accepted under the same licence with a DCO sign-off; see [CONTRIBUTING.md](https://github.com/SaqibMehdi123/SkillAttest/blob/main/docs/CONTRIBUTING.md).
