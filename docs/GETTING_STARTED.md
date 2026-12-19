# Getting started with SkillAttest

SkillAttest answers two questions about any AI agent skill (a `SKILL.md`
folder, a Claude Code plugin, or an MCP server config):

1. **Does it contain known risky patterns?** — it looks for stolen-password
   tricks, hidden instructions to the AI, dangerous commands, and leaked keys.
2. **Does it work?** — it runs the skill's own tests in a locked-down sandbox.

A PASS means none of the known patterns were found and the author's tests
pass. It is evidence, not a guarantee that a skill is harmless: a new or
cleverly reworded attack can get past pattern checks.

Pick the section that fits you. Each one is a few minutes.

---

## I wrote a skill and want to check it

**Step 1 — install** (Python 3.10 or newer):

```bash
pip install skillattest
```

**Step 2 — check it:**

```bash
skillattest check path/to/my-skill
```

You get a one-line result (**PASS** or **FAIL**), a grade from A to F, and — if
something is wrong — a short list of problems, each with a *How to fix* line.
Fix them and run the command again.

**Step 3 — reach grade A by adding tests.** Without tests the best grade is B,
because nothing shows the skill actually works. An A needs at least 3 test
cases, 2 of which run your skill's own scripts, and 1 of those must check the
output (not just the exit code). See the
[grade A minimum](TEST_SUITE_SPEC.md).

```bash
skillattest init path/to/my-skill
```

This creates `skillattest.yaml`. Open it and replace the example with a real
command your skill runs and what its output should contain. The format is
explained in [TEST_SUITE_SPEC.md](TEST_SUITE_SPEC.md). Then run
`skillattest check` again.

> Tests run inside a sandbox. That works out of the box on **Linux**. On
> **macOS or Windows**, install [Docker](https://docs.docker.com/get-docker/)
> and SkillAttest uses it automatically. Without either, `check` still scans
> the skill and tells you the tests were skipped.

**Step 4 — publish a certificate** so other people can trust your skill:

```bash
skillattest keygen                    # once: creates your signing key
skillattest certify path/to/my-skill
```

This writes a `.skillattest/` folder into the skill with a signed certificate,
a badge (`skillattest-badge.svg`) and a report. Commit that folder. Keep the
key file it printed (`~/.skillattest/skillattest.key`) private.

**My skill is flagged for something it only quotes.** Example attacks in
your tests, docs or changelog are already handled: they show up as "to
review" and don't fail the check, unless your SKILL.md points the agent at
that file. For files the agent *does* use - say a detector script that
contains the attack phrases it looks for - create `.skillattest-ignore.yaml`
in the skill folder:

```yaml
ignore:
  - rule: ST-SEC-003            # the rule id shown in the problem list
    files: [scripts/detector.py, references/attack-patterns.md]
    reason: The phrases the skill's own injection filter looks for.
```

Each entry turns off **one rule in the files you name**, and you must say
why. A folder name ending in `/` means everything in that folder. It never applies to
`SKILL.md`, and everything it hides is listed in the result and in your
certificate, so other people can see it.

---

## My team wants this in CI (GitHub)

Add this file to your repository as `.github/workflows/skillattest.yml`:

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

That's all. Every push and pull request is checked, problems are listed in the
job log and the uploaded report, and the build fails if a serious problem is
found. To also see them as annotations on the code (the Security tab), set
`upload-sarif: 'true'` and add `security-events: write` to the job.

**Pull requests are only read.** The `check` job uses `mode: scan`: it reads
the files and runs nothing from them (no skill code, no tests, no change to
the runner). It has no `id-token` permission, so nothing a pull request
contains can be signed in your repository's name. Only pushes to `main` run
the tests and produce a signed certificate.

To check specific paths, list them one per line under `path:` in scan mode.
The job fails if a path is missing or has nothing to scan, and the job
summary lists everything that was checked.

**Your certificate is signed automatically.** On `main`, the `id-token: write` line lets
GitHub vouch that *your repository's workflow* produced the certificate
(this is "keyless signing" with Sigstore — there is no private key to create,
store or leak). Anyone can check it:

```bash
skillattest verify path/to/skill --github-repo your-name/your-repo
```

It fails if the certificate was made by any other repository, or if the
skill changed afterwards. (To verify keyless certificates, install the extra
once: `pip install "skillattest[keyless]"`.)

**Prefer your own key?** Run `skillattest keygen`, store the base64 of
`~/.skillattest/skillattest.key` as a repository secret named
`SKILLATTEST_SIGNING_KEY`, and pass it to the step with
`env: SKILLATTEST_SIGNING_KEY: ${{ secrets.SKILLATTEST_SIGNING_KEY }}`.
A key takes priority over keyless signing.

More options (stricter policy, test timeouts, Docker isolation) are listed in
[action.yml](../action.yml).

---

## My company wants to check skills before people install them

**Before installing any third-party skill**, check it straight from GitHub,
without cloning or installing anything:

```bash
skillattest check https://github.com/owner/repo
skillattest check https://github.com/owner/repo/tree/main/skills/pdf   # one skill in a collection
```

SkillAttest downloads the repository to a temporary folder, scans it, shows
the exact commit it checked, and deletes the folder. Nothing from the skill
runs, and the skill's own ignore file is not applied. For private
repositories (or many checks in a row), set `GITHUB_TOKEN`. Already
downloaded? `skillattest check path/to/downloaded-skill` works the same way.

Only allow skills that **PASS**. For skills that come with a certificate, also
check who issued it and that nobody changed the skill afterwards. Anyone can
sign a certificate, so `verify` needs to know whose signature you trust:

```bash
# signed in CI by a GitHub repository you trust (keyless):
skillattest verify path/to/downloaded-skill --github-repo trusted-org/skills

# signed with a key whose public half you were given:
skillattest verify path/to/downloaded-skill --pubkey trusted-team.pub
```

Without one of these, `verify` says "issuer not checked" and fails
(`--allow-any-issuer` accepts it anyway, but then the certificate shows
nothing about who issued it). Every run also checks SkillAttest's public
revocation list and rejects revoked keys and skills; `--no-revocations` skips
that, and `--revocations your-list.json` uses your own list.

No terminal? Paste the certificate into the
[verification page](https://saqibmehdi123.github.io/SkillAttest/verify.html):
it checks the signature, expiry and revocation in your browser and, if you
choose the skill's folder, that the files are unchanged. Nothing is uploaded.

**Skills you did not write:** a skill can ship its own
`.skillattest-ignore.yaml` to hide findings. To see everything anyway, add
`--no-ignore-file`:

```bash
skillattest check path/to/downloaded-skill --no-ignore-file
```

**Setting a company rule:** `--min-grade B` makes `verify` reject anything
below grade B. `--strict` rejects any certificate that hid findings (with an
ignore file or `--suppress`). Exit codes are designed for automation: `0` = OK, `1` = not OK,
`2` = could not run (for example, a missing file).

**Running untrusted skills' tests:** use Docker isolation for skills you do
not trust — `skillattest check path/to/skill --sandbox docker`. See
[SECURITY.md](SECURITY.md) for exactly what the sandbox does and does not
protect against.

---

## Quick reference

| I want to… | Command |
| --- | --- |
| Look for risky patterns and run the skill's tests | `skillattest check <skill>` |
| Check a skill on GitHub before installing it | `skillattest check https://github.com/owner/repo` |
| Add an AI review of the skill's intent | `skillattest check <skill> --deep` |
| Use another AI provider, or a free local model | `skillattest check <skill> --deep --deep-provider ollama --deep-model <model>` |
| See every finding in detail | `skillattest scan <skill>` |
| Add tests to my skill | `skillattest init <skill>` |
| Run only the tests | `skillattest test <skill>` |
| Create my signing key (once) | `skillattest keygen` |
| Publish a signed certificate | `skillattest certify <skill>` |
| Check someone's certificate | `skillattest verify <skill> --pubkey <their .pub>` |

Every command accepts `--json` for scripts and `--help` for all options.
