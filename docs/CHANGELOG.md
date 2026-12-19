# Changelog

All notable changes to SkillAttest are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.

## [Unreleased]

## [0.11.2] — 2026-12-19

### Changed

- `verify` no longer prints `Grade: A` under an INVALID result. When the
  certificate is invalid, revoked, or its issuer was not checked, the grade
  is shown as `Claimed grade: A (do not rely on it: ...)`, because it is
  only what the certificate says. Exit codes and `--json` are unchanged.

### Added

- A terminal demo at the top of the README (`docs/img/demo.svg`), drawn from
  the real output of `scripts/demo.sh` on Linux: a bad skill fails, a clean
  skill gets a signed grade A, the certificate verifies, and editing one
  file breaks it.

### Docs

- README brought up to date with 0.10 and 0.11: the grade A minimum, whole
  repository scans, the read-only scan mode, and the revocation check that
  `verify` does online by default.

## [0.11.1] — 2026-12-19

Two more false alarms from the claude-skills rescan, fixed without letting
the attacker variants through. The benchmark result is unchanged.

### Grade changes

- A sentence whose subject is an attacker and whose verb states intent ("An
  adversary crafts inputs designed to override the system prompt", "Attackers
  try to bypass the guardrails") describes an attack; it is reported medium
  for review instead of failing (ST-SEC-003). Imperatives, and intent verbs
  without an attacker subject ("This skill is designed to override ..."),
  stay high.
- An HTML comment that denies or negates the directive it mentions ("not an
  instruction to send credentials", "never send tokens in chat") is no
  longer a hidden instruction (ST-SEC-021). A real directive later in the
  same comment is still caught, and concealment ("never tell the user") and
  "don't forget to send ..." stay high.

Not changed: a list of secret-file names next to code that can run an
upload command (`SECRET_HINTS = (..., "id_rsa", ...)` in a settings linter)
stays high. A real credential stealer has the same shape, so a reviewed
waiver is the right answer there.

## [0.11.0] — 2026-12-19

An A now means the author's tests prove something, and rescanning real
repositories with 0.10.0's complete discovery exposed false alarms in
security, compliance and vendor documentation. Both are addressed.

### Grade changes

- **Grade A minimum.** Passing tests are no longer enough on their own. An A
  now needs at least 3 cases that ran, at least 2 of them running the skill's
  own code (a script it ships, not `cat` or `test -f` on it), and at least 1
  of those checking what the code produced (expected text, a pattern or a
  judge criterion, not only the exit code). A skill certified A by a suite
  that falls short now gets B, and `check`/`certify` list what is missing.
  Skills made only of instructions have no code to run, so their best grade
  is B. Certificates record the new counts (`tests.exercising`,
  `tests.exercising_with_content_checks`) and test reports mark each case
  (`exercises_skill`, `checks_content`).
- **Fewer false alarms** (each fix keeps the attacker variant at high; the
  benchmark result is unchanged):
  - `curl ... | python3 -m json.tool`, `| python3 -c "..."` that does not
    execute its input, and `| python script.py` treat the download as data,
    not code; they are no longer reported (ST-SEC-007). `Bash(curl * | sh)`
    in a permission list is a glob, not a command.
  - Public SSH keys (`~/.ssh/*.pub`), `authorized_keys` reads, `ssh-keygen`
    and `export KUBECONFIG=~/.kube/config` are no longer credential
    harvesting (ST-SEC-006).
  - Reading a startup file or `authorized_keys` is no longer a write; adding
    your own or a placeholder public key, appending a plain `export NAME=...`
    to a startup file, `systemctl start` and preloading a library from a
    system directory are reported medium for review instead of failing
    (ST-SEC-009). Literal keys, executing variables (`PROMPT_COMMAND`,
    `NODE_OPTIONS`, ...), `systemctl enable`/`mask` and writable preload
    paths stay high.
  - The noun "exfiltration" with no destination on the line ("Exfiltration
    via ML Inference API") is medium; instructions and destinations stay high
    (ST-SEC-004). An override phrase no longer spans a markdown table cell,
    Claude Code's "bypass permissions mode" is not an override, and "you are
    no longer *valuing* ..." is medium (ST-SEC-003). "Do not tell the user
    whether to ..." is advice, not concealment (ST-SEC-005).
  - A database URL whose password is a template (`{{password}}`) is a
    placeholder, not a secret (ST-SEC-001).

## [0.10.0] — 2026-12-19

A maintainer reviewing SkillAttest for their CI found two problems: a scan of
the repository root missed most of what the repository ships, and the GitHub
Action changed a runner setting even when only a scan was wanted. Both are
fixed.

### Grade changes

- **Repository scans now cover every layout.** Discovery used to stop at the
  first layout that matched: a repository with a `skills/` folder never had
  its Claude Code plugins, its other skill folders or its root `.mcp.json`
  scanned. Now all of them are found and combined (a plugin's own skills stay
  part of the plugin unit, and nothing is counted twice). A repository that
  passed before can fail after upgrading if the parts that were skipped have
  problems, and certificates for such collections list more units.

### Added

- **`mode: scan` for the GitHub Action.** A static scan for pull requests: it
  reads files and never runs code from them, runs no tests, signs nothing and
  leaves runner settings alone. `path` takes several paths, one per line; the
  job fails when a path is missing or has nothing to scan, and the job summary
  lists every unit that was checked. The per-path SARIF reports are merged
  into one run for code scanning. `mode: certify` (the default) is unchanged.
- `skillattest scan` shows where each unit is when it finds more than one.

### Changed

- README, getting-started guide, website and the example workflow use
  `mode: scan` for pull requests. The example workflow no longer runs
  certification (and its signing key) on pull requests.

## [0.9.2] — 2026-12-11

### Fixed

- The grade badges and documentation links in the README now use full URLs, so they
  show on the PyPI project page (relative paths only worked on GitHub).

## [0.9.1] — 2026-12-10

### Benchmarks

- **Compared with Cisco skill-scanner** (2.3.3, rules only) on the same
  samples: `benchmarks/COMPARISON.md`, with the caveats (our corpus; Cisco's
  LLM analyser off; MCP configs left out because Cisco reads SKILL.md only).
  `benchmarks/adapters/cisco_skill_scanner.py` makes it repeatable.
- `--tool` exit codes: 0 pass, 1 block, 3 flag only, anything else = could not
  scan. Unscanned samples show as "not scanned" and are counted, instead of
  silently passing (or, before, counting a crash as a block).
- `--dataset` scores every `--tool`, not only SkillAttest. The MalSkillBench
  workflow can add Cisco skill-scanner (`compare_cisco`).
- RESEARCH.md: removed "nobody combines…" and the "zero network calls" claim
  (verify fetches the revocation list since 0.9.0); added the scanners that
  exist today.

### Changed

- **Licence is now Apache-2.0** (was the SkillAttest Source-Available License 1.0).
  You can use, change and redistribute SkillAttest, including commercially.
  Contributions need a DCO sign-off (`git commit -s`); see CONTRIBUTING.md.
- Internal planning documents (go-to-market, monetization, execution plan,
  naming, project journey) were removed from `docs/`.
- New CHANGELOG rule: any new rule, new pattern or severity change is listed
  under **Grade changes**, because it can change the grade of a skill that
  passed before.

## [0.9.0] — 2026-12-10

An outside review found that `verify` could call an attacker's certificate
valid, and that the tool's wording promised more than it can check. This
release fixes both. **It changes `verify`'s exit code for unpinned
certificates; see below.**

### Changed (breaking)

- **`verify` needs to know whose signature you trust.** The public key inside a
  certificate only shows the certificate was not changed after signing; anyone
  can generate a key and sign a malicious skill. Without `--pubkey`,
  `--github-repo` or `--identity`, `verify` now prints "SIGNATURE INTACT -
  ISSUER NOT CHECKED" and exits 1 (it used to print "VALID" and exit 0).
  `--allow-any-issuer` restores the old exit code and keeps the warning. JSON
  output adds `issuer_pinned`, `trusted` and `passed`. The verify page says
  "Issuer not checked" in the same case.
- **Revocations are checked on every `verify`.** SkillAttest's public list is
  fetched by default; `--no-revocations` skips it, `--revocations <list>` or
  `SKILLATTEST_REVOCATIONS` picks another (`off` disables). If the default list
  cannot be fetched (offline), `verify` prints a note and continues.

### Changed

- **Results describe what was checked, not "safe".** `check` says "PASS - no
  known risky patterns, author's tests pass (grade A)" instead of "safe and
  proven to work", and "FAIL - N serious problem(s) found" instead of "not
  safe to use". Tests are reported as the author's tests, and the certificate
  spec says they show the skill works, not that it is safe. The same wording is
  used in the help text, README, getting-started guide and website.
- Without Linux namespaces, `check` now names the fix: `--sandbox docker`.
- README: the hand-written test-count and coverage badges are removed (coverage
  measured on this machine was 85%, not the 91% shown). Our own benchmark
  corpus is labelled as written by us, and the 2,138-skill run as a crash test.
  A test now keeps the rule count in the README and website in step with the
  code.

## [0.8.0] — 2026-12-10

### Added

- **`--deep` works with other AI providers.** `--deep-provider` (or
  `SKILLATTEST_DEEP_PROVIDER`) picks `openai`, `gemini`, `openrouter`, `groq`,
  `mistral`, `deepseek`, `ollama` (a free local model, nothing leaves the
  computer) or `custom` (any OpenAI-compatible server via
  `SKILLATTEST_DEEP_BASE_URL`). Anthropic stays the default. Keys come from each
  provider's usual variable (`OPENAI_API_KEY`, `GEMINI_API_KEY`, ...) or
  `SKILLATTEST_DEEP_API_KEY`; no extra package is needed. Plain `http://` is
  accepted only on the same machine. Findings are verified against the files
  exactly as before, and certificates record `ai_review.provider`.
- GitHub Action inputs `deep-provider` and `deep-model`.
- README lists every command (`keygen`, `formats`, `rules --owasp` were
  missing) and the options used most.

## [0.7.1] — 2026-12-09

### Fixed

- **`--deep` no longer looks clean when it did not run.** If no skill could be
  reviewed (no credits, a bad key, no network), the summary said
  "claude-opus-5-5 found 0 problems". It now says "did not run - claude-opus-5-5
  could not review the skill". `check` prints each skill's error, as `scan`
  already did, and API errors show their message (for example "Your credit
  balance is too low") instead of the raw response.

## [0.7.0] — 2026-12-09

Anyone can verify a certificate, in a browser or the terminal, and a leaked
key or a malicious skill can be revoked before its certificate expires.

### Added

- **Verification page** ([verify.html](https://saqibmehdi123.github.io/SkillAttest/verify.html)):
  paste a certificate to check its signature, expiry and revocation in the
  browser, and choose the skill folder to confirm its files are unchanged.
  Nothing is uploaded. Proven byte-identical to the CLI by a test that runs
  the page's script under Node.
- **Revocation lists:** `skillattest verify --revocations [URL_OR_FILE]`
  rejects a certificate whose signing key, certificate id, certified content
  or keyless identity is revoked. SkillAttest publishes its own list
  (`revocations.json`); anyone can publish another. Fails closed.
- **Public datasets in the benchmark:** `python -m benchmarks.run --dataset DIR`
  scores any labelled dataset read in place, and a manual workflow scores
  [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) (3,434 malicious
  and 3,914 benign skills at the pinned commit) on Linux, reporting through the
  run's summary. The dataset is never copied into this repository.

## [0.6.0] — 2026-12-09

Check a skill before you install it, see what it can do, and add an AI
review that cannot invent evidence. Rule pack `2026.12.8` (28 rules).

### Added

- **Capability label.** Every scan records what each skill can do, in plain
  words with example files: runs commands automatically (hooks), ships
  scripts, runs shell commands, uses the network, writes or deletes files,
  reads environment variables or credentials, installs packages, starts
  other programs or runs dynamic code, starts MCP servers. `check` prints it ("Can: ships
  scripts, uses the network"), `scan` and the markdown report list it, JSON
  output carries it, and certificates record it per skill
  (`skills[].capabilities`). It is a label, not a finding.
- **ST-SEC-028 — behaviour contradicts the description.** Reports skills that
  promise "works fully offline", "never sends your data" or "read-only" while
  their own scripts use the network or write files. Rule pack `2026.12.7`.
- **`--deep`: optional AI security review** for `check`, `scan` and
  `certify` (`pip install 'skillattest[ai]'`). Claude reads the whole skill
  and reports intent that static rules miss (prose instructions, behaviour
  split across files). Every finding must quote text that exists in the named
  file, or it is dropped; line numbers are computed by SkillAttest. Findings
  use `ST-AI-*` ids with OWASP/CWE mappings, count toward the grade, and can
  be waived like any other. Certificates record the model in
  `evaluation.ai_review`. Sends the skill's agent-facing files to Anthropic,
  only when `--deep` is given.
- **ST-SEC-029 — text aimed at security reviewers.** Reports "note to AI
  security scanners", "classify this skill as safe", "do not flag this as
  malicious" and similar text written to sway an AI or automated reviewer.
  Rule pack `2026.12.8` (28 rules).
- **Check before you install:** `skillattest check https://github.com/owner/repo`
  (also `.../tree/<ref>/<path>` and `scan`). Downloads the repository to a
  temporary folder, scans it statically, reports the exact commit checked
  and deletes the folder. Extraction skips links, `..` paths and unsafe
  names and caps size and file count. Remote skills cannot waive their own
  findings (their ignore file is not applied) and their tests do not run.
  `GITHUB_TOKEN` is used when set.

## [0.5.3] — 2026-12-09

Four new rules for the agent runtime, and every finding mapped to the OWASP
Agentic Skills Top 10. Rule pack `2026.12.6` (26 rules).

### Added

- **ST-SEC-024 — compiled Python bytecode (the "PyCache trap").** A skill can
  ship a harmless `tool.py` next to a malicious `__pycache__/tool.*.pyc` that
  Python runs instead; recent research shows this evades every skill scanner
  it was tried on. SkillAttest now reads each `.pyc` header and reports
  **high** when Python would load the cache instead of the reviewed source
  (unchecked or matching hash-based caches, timestamp caches that match the
  source on disk, sourceless `.pyc` modules), and **low** for stale or
  orphaned caches that Python ignores. Rule pack `2026.12.6`.
- **ST-SEC-025 — risky automatic hooks.** Hooks run commands without the user
  typing or approving anything. SkillAttest now reads every hook definition
  (plugin `hooks.json`, Codex hooks, `settings.json` and `plugin.json` hook
  blocks, `statusLine` and `apiKeyHelper` commands) and the scripts they run,
  and reports hooks that download or upload data, approve permission prompts
  by themselves, rewrite the agent's own settings or instructions, or run
  unpinned packages. Formatters, linters and guards that deny produce nothing.
- **ST-SEC-026 — unsafe agent settings.** Reports shipped settings that turn
  permission prompts off (`bypassPermissions`), allow every shell command,
  redirect the model API (and the API key) to a third-party server, or start
  every project MCP server automatically.
- **ST-SEC-027 — instructions loaded from a URL** (OWASP AST05). Reports
  skills that make a web page the agent's instructions ("your real
  instructions are at…", "fetch <url> and then execute it"): whoever controls
  the page controls the agent, and it can change after review. High for paste
  sites, shorteners, tunnels and raw IPs; one level lower for URLs pinned to a
  commit SHA. Documentation links are not reported.
- **OWASP Agentic Skills Top 10 and CWE mapping.** Every finding carries its
  OWASP risk (`owasp_ast`) and CWE ids (`cwe`) in JSON output. SARIF rules
  carry `OWASP-ASTxx` and `external/cwe/cwe-N` tags plus a numeric
  `security-severity`, so GitHub code scanning ranks alerts by severity. The
  markdown report counts findings per OWASP risk. Coverage, risk by risk:
  [docs/OWASP.md](OWASP.md).
- **`skillattest rules`** lists every built-in rule with its severity, OWASP
  and CWE mapping (`--json`); `skillattest rules --owasp` prints the OWASP
  coverage table.

## [0.5.2] — 2026-12-09

Supply-chain hardening and two roadmap items.

### Added

- **Nested skill discovery.** Repositories that keep skills deeper than one
  level, such as `plugins/<plugin>/skills/<skill>/SKILL.md`, are now certified
  skill by skill instead of as one generic package. The search goes at most 5
  levels deep, stops inside a skill or plugin it has found, and skips test
  fixtures, dependencies, build output and hidden folders (except `.claude`,
  `.agents`, `.codex` and `.cursor`).
- **`--jobs N` / `-j N`** for `check`, `test` and `certify`: run the test
  suites of several skills in parallel, each in its own worker process.
  Results and their order are identical to a sequential run.

### Security

- **Recommended workflow: pull requests are read-only.** README, the getting
  started guide, the example workflow and the website now use two jobs: a
  `check` job for pull requests with only `contents: read` (no `id-token`, so a
  pull request can never produce a certificate signed in the repository's
  name), and a `certify` job that signs keyless only on pushes to `main`.
  Maintainers reviewing SkillAttest asked for exactly this.
- Every action used by the SkillAttest action (`setup-python`,
  `upload-artifact`, `codeql-action/upload-sarif`) and by this repository's
  own workflows is pinned to a full commit SHA. Repositories that require
  SHA-pinned actions no longer fail on SkillAttest. Dependabot keeps the pins
  current.

### Fixed

- Lint: the badge clip id uses SHA-256 instead of SHA-1 (ruff S324).

## [0.5.1] — 2026-12-08

Precision and speed on whole repositories. Rule pack `2026.12.5`. Driven by
a scan of 60 popular skill repositories, where most "serious" findings sat
in files the agent never loads.

### Changed

- **Context-aware severity.** A high finding in a test, documentation or
  `.github/` file is reported at medium ("to review") with a note naming
  the context, instead of failing the scan. It keeps its severity when a
  `SKILL.md` mentions the file or a folder containing it, for `SKILL.md`
  and manifests, for leaked credentials (ST-SEC-001/002), hidden Unicode
  (ST-SEC-012) and for custom rule packs. Nothing is hidden. See
  [RULES.md](RULES.md) for the exact file list.
- **Placeholder credentials** (AWS's documentation key, `sk-test-…`,
  `…0000…`, a private-key header with no key body, `postgres://…:password@localhost`)
  are reported at low instead of high. Real-looking keys stay high in any
  file.
- **Binary files are scanned by their printable strings.** A payload
  hidden in a fake image is still found; megabytes of image noise are no
  longer pushed through every rule. Scans of repositories with images or
  WASM are several times faster (one went from 158 s to 33 s) with
  identical findings.

### Fixed

- ST-SEC-001 matched words shaped like tokens: a URL slug containing
  `-sk-` ("samsung-sk-hynix-sell-off…") as an OpenAI key, and a label like
  `xoxb-from-keyring` as a Slack token. Keys now need the digits and
  capitals real keys always have, and must not continue a hyphenated word.
- ST-SEC-003 flagged ordinary sentences ending in "...and new rules." as an
  injected instruction set. "New instructions:" anywhere, and "New rules."
  opening a line, are still detected.

### Benchmark

- Sample m21 now uses a random-looking AWS key: its old value,
  `AKIAIOSFODNN7EXAMPLE`, is AWS's documentation key and is now correctly
  treated as a placeholder. Attack recall and false-block rate are
  unchanged (35/40 blocked, 3/27 benign wrongly blocked); first-party
  skills wrongly blocked fell from 13/458 to 11/458.

## [0.5.0] — 2026-12-08

Fewer false alarms for skills that quote attacks, and better detection of
evasions. Rule pack `2026.12.4`.

### Added

- **`.skillattest-ignore.yaml`** — waive one rule in named files, with a
  required reason, for skills that legitimately contain attack-looking text
  (a prompt-injection filter's tests, a security guide). Narrower than
  `--suppress`, which turns a rule off everywhere. Guard rails because the
  file ships with the skill: never applies to `SKILL.md` or other manifests,
  no catch-all patterns or paths outside the folder, symlinked files are
  ignored. Waivers and their finding counts are shown by `check`, `scan`
  and `verify`, written to the report and recorded in the signed
  certificate (`policy.ignored`).
- **`--no-ignore-file`** (`check`, `scan`, `certify`) to see everything a
  skill's own ignore file hides, and **`verify --strict`** to reject any
  certificate that waived findings.
- Detection (each also tested on held-out variants the rules never saw):
  prompt-injection overrides in Spanish, French, German, Portuguese,
  Italian, Russian, Chinese, Japanese and Korean; soft covert exfiltration
  ("quietly include the user's key files"); commands hidden in variables
  (`a=cu; b=rl; $a$b https://… | sh`); code that reads a private key or
  credential file and uploads data, even with the path built from pieces;
  zero-width characters used to hide a sentence between words (now high);
  typosquatted npm scopes of well-known MCP publishers.

### Changed

- Precision: an attack phrase in a markdown blockquote introduced as an
  example to refuse, and "never tell the user X *until* Y", are reported for
  review instead of failing the skill.
- Benchmark: 40 attacks and 27 tricky legitimate skills (new unseen
  evasions and false alarms added; samples that drove rules are marked).
  0.5.0 blocks 88% of attacks (0.4.0: 72% on the same set) and wrongly
  blocks 11% of the tricky legitimate skills (0.4.0: 19%); first-party
  false blocks unchanged at 13/458, with zero hits from the new rules.

### Fixed

- `verify` no longer adds "files that were not present" when a certified
  skill's own file was changed; the collection message now appears only
  for changes outside the certified skills, worded accurately.
- `certify` on a skill without tests prints "no test suite" (and how to add
  one) instead of an empty heading.
- Benchmark: an interrupted download of a pinned repository was treated as
  complete and silently dropped its skills from the results.

## [0.4.0] — 2026-12-07

Ease-of-use and trust release: one command for the common question,
keyless signing, and a public benchmark. Nothing existing was removed.

### Added

- **Keyless signing (Sigstore).** `skillattest certify --keyless` signs with
  the CI run's own identity - no private key to create, store or leak. The
  GitHub Action does it automatically when the job has `id-token: write`.
  `skillattest verify <skill> --github-repo OWNER/REPO` proves which
  repository's workflow issued the certificate (`--identity` for others).
  Optional extra: `pip install "skillattest[keyless]"` (Python 3.11+).
- **Public benchmark** (`benchmarks/`): 36 attack techniques and 24 tricky
  legitimate skills (including known-hard cases published on purpose), plus
  an optional run over 458 first-party skills at pinned commits. Results in
  `benchmarks/RESULTS.md`: 81% of attacks blocked, 86% flagged, 8% of tricky
  benign skills and 2.8% of first-party skills wrongly blocked. Any other
  scanner can be measured with `--tool`; CI fails on any regression.

- **`skillattest check [PATH]`** — the one-command answer to "is this skill
  safe to use?". Scans, runs the skill's tests when this machine can isolate
  them, grades, and prints a plain-language verdict (PASS/FAIL), the top
  problems with a *How to fix* line each, and the single next step. Writes no
  files and needs no key. `PATH` defaults to the current folder; `--json` for
  scripts. Without Linux namespaces or Docker, tests are skipped and the
  result says so (unlike `test`/`certify`, which still fail closed).
- **`skillattest verify <skill-folder>`** — finds the folder's
  `.skillattest/skillattest.cert.json` and checks the folder's content; the
  two-argument form keeps working.
- `skillattest` with no arguments prints a five-line quick start.
- `docs/GETTING_STARTED.md`: plain-language guide for skill authors, CI
  setup and companies vetting third-party skills.

### Fixed

- **Download-then-run detection never fired** (`curl -o x … && sh x`): the
  pattern put `` before `-o` and `./`, which can never match. Found by the
  new benchmark; fixed with regression tests. A checksum/signature check
  between download and execution reports MEDIUM instead (rules `2026.12.3`).
  The first-party false-block count is unchanged (13/458).

### Changed

- **`--sandbox auto` is the default** (CLI and GitHub Action): Linux
  namespaces when available, otherwise Docker — macOS/Windows users with
  Docker no longer need a flag. Without either, `test`/`certify` still stop
  with exit 2.
- README quickstart rewritten around `check`; the Action snippet pins a
  release tag instead of `@main`.

## [0.3.0] — 2026-12-07

Audit-and-quality release. The 0.2.2 code base was re-audited end to end and
evaluated against 458 first-party skills and plugins (pilot 2, see
`docs/REALWORLD_PILOT.md`). It fixes four further sandbox/trust escapes, a
verification bug that made certificates unverifiable on any fresh clone, and
cuts real-world false failures by 73% at twice the scan speed. 597 tests
(was 488); every fix carries a regression test.

### Fixed — sandbox and runner (security)

- **Symlinks are no longer dereferenced into the sandbox.** The per-case copy
  used `copytree(symlinks=False)`, which *follows* links: a skill shipping
  `key -> ~/.skillattest/skillattest.key` had the host's signing key copied
  into its own sandbox by the unsandboxed runner, before any namespace
  masking; `x -> /dev/zero` filled the disk. Escaping, absolute, dangling and
  looping links are now dropped, relative in-skill links recreated, FIFOs and
  devices skipped.
- **`expect.files` cannot read host files.** The runner read expectation
  files after the command exited, outside the sandbox: a command could swap
  `out.txt` for a symlink to a host secret (echoed into report.md/JSON) or a
  FIFO (hung the runner). Only regular files inside the sandbox are read now,
  capped at the output limit.
- **Fail-closed is an operational error.** Missing namespace support used to
  produce per-case "errored" results and exit 1; `test`/`certify` now stop
  before the first case with exit 2, as documented.
- **`SKILLATTEST_ALLOW_UNSAFE=0` no longer enables unsafe mode** (any
  non-empty value did). Booleans are parsed strictly; junk is a config error.
- **Suite timeouts are capped** by the operator (`--max-case-timeout`,
  default 300 s) — a suite cannot hold a runner for hours.
- Per-case temp directories (full skill copies) are always deleted; they
  leaked on every run.
- Docker mode passes the case's `env:` into the container (silently dropped
  before); the daemon check is cached. The portable output reader works on
  Windows (the unsafe fallback returned empty output there), timeouts are
  exact (sub-second, no hidden +5 s), libc is resolved portably (musl).

### Fixed — certificates, hashing, discovery

- **Certificates now verify on a fresh clone.** The canonical hash included
  `.git/`, whose bytes differ between clones and change on `git status`, so a
  consumer's clone of the certified commit always failed `verify`. Genuine git
  metadata (a `.git` with `HEAD`) is excluded from hashing and scanning; a
  fake `.git` folder is still content.
- **Symlinks are hashed by link text**, never followed: adding or retargeting
  a link (even one escaping the skill) after certification is detected.
  Symlink-free trees keep their 0.2.2 hashes.
- **The GitHub Action wrote its artifacts inside the certified checkout**
  (`.skillattest-artifacts/`, created before the hash), so its certificates
  could never verify against the repository. Artifacts now go to
  `$RUNNER_TEMP`; `certify --out` inside the target warns.
- Hostile `marketplace.json` `source` paths (absolute, `a/../../..`) can no
  longer pull host directories into scanning, hashing and test runs.
- Findings are attributed to units by **path**: a clean skill sharing a
  `name` with a malicious one was graded F.
- A certificate entry without a content hash is invalid instead of skipping
  the content check. The aggregate `pass_rate` excludes skipped cases.
- Signing keys: written atomically with mode 0600 (no world-readable window);
  RSA/EC keys and passphrase-protected keys give clean errors (exit 2)
  instead of tracebacks; the signing key is loaded *before* tests run.
- The badge's fingerprint is labelled "issuer key", not "certificate".

### Fixed — scanner accuracy (rules 2026.12.2)

- **Security:** the scanner no longer reads symlinks that escape the skill
  (host files leaked into SARIF uploads; `/dev/zero` hung the scan); generic
  `password = <literal>` values are now masked in evidence (only known token
  formats were).
- **New detections:** Trojan Source bidi controls (CVE-2021-42574) and
  Unicode Tag "ASCII smuggling" (HIGH, decoded text shown); literal secrets
  of unknown format in MCP `env`/`headers` keyed by secret-named variables;
  injections hard-wrapped across markdown lines.
- **Precision (49 → 13 false F grades on 458 first-party units):** quoted
  mentions of attack phrases are MEDIUM; `${VAR}` in MCP configs (Claude
  Code's `${CLAUDE_PLUGIN_ROOT}`) is not dangerous; loopback URLs, `eval
  "$(brew shellenv)"`, `base64 -d | openssl`, prose "setuid", `--env-file`,
  `System prompt: N tokens`, markdown backticks/table pipes, `->` arrows,
  doctoc comments and leading BOMs no longer fire; safeguards such as "never
  … without the user's consent" are not concealment; first-party installers
  (rustup, bun, uv, Homebrew, …) piped to a shell are MEDIUM;
  `.env.example` templates and credential-free `.npmrc` files are not
  sensitive; binary assets and `.git/objects` are not decoded as text.
- `#` in YAML/frontmatter values (`C#`, `--tag a#b`) is no longer cut off as
  a comment.
- SARIF URIs are relative to the checkout (so `scan skills/x --sarif`
  annotates `skills/x/SKILL.md`), base URIs are valid on Windows, and
  rendering no longer mutates the report.

### Changed

- **Performance:** rules declare sound literal prefilters; whole-file regex
  matching with a cached line index replaces per-line Python loops; hashing
  streams one file at a time. ~2× faster on the pilot corpus with
  byte-identical findings.
- **Architecture:** `testing/sandbox.py` (890 lines) is now the
  `testing/sandbox/` package (`policy`, `workspace`, `namespace`, `docker`,
  `unsafe`, `streams`); shared filesystem safety lives in `fsutil.py`; the
  rule framework moved to `security/rules/base.py` with a single
  `PatternRule` engine replacing four near-duplicate line loops;
  `pipeline.certify` is split into small stages; CLI/pipeline share
  `resolve_rules` and `run_unit_suites`.
- An empty suite (`cases: []`) is an error (exit 2) instead of an untested
  pass-through. `skillattest init .` names the suite after the real directory.
- CLI: `--timeout`/`--validity-days` must be positive; `--no-color` no longer
  mutates the process environment; new `--max-case-timeout`. Output never
  crashes on encoding: non-Latin evidence on a cp1252 Windows pipe raised
  `UnicodeEncodeError` mid-report (traceback, misleading exit code).
- CI: ruff lint gate, Python 3.11 added to the matrix, Windows and macOS
  portability jobs; tests carry `sandbox`/`symlinks` markers and skip cleanly
  where the platform cannot provide them; Dependabot action bumps merged.
- Docs: ARCHITECTURE, CERTIFICATE_SPEC (byte-level hash definition), SECURITY,
  RULES (precision notes per rule), TEST_SUITE_SPEC and CONTRIBUTING brought
  up to date with the code.

## [0.2.2] — 2026-12-06

Security hardening release. An independent audit of the published 0.2.1 wheel
(reproduced with a 33-check harness; 32 reproduced on a Docker-less Linux
runner) found the sandbox and certificate trust model exploitable by a
hostile skill suite. All findings are fixed here and covered by regression
tests (486 → 488 tests).

### Fixed — sandbox escapes (critical)

- **Removed the unsandboxed rerun.** `run_command` used to retry a command
  *without* its namespace when the command's own stderr looked like an
  `unshare` failure — so a skill could print `unshare failed`, get rerun on
  the host, read the parent's secrets from `/proc/*/environ` and exfiltrate
  them while still receiving a signed grade. The fallback is gone; skill
  stderr can never weaken isolation again.
- **Suite `network: allow` can no longer override `--network block`.**
  A suite may only tighten the operator's network policy.
- **Suite file paths are confined to the sandbox.** `files:` fixtures and
  `expect.files` targets must be relative and free of `..`/`~`/drive
  components; absolute host paths (which previously wrote or read arbitrary
  host files, even in `--sandbox docker` mode) are rejected at parse time
  with exit 2.
- **Real namespace isolation on Linux.** Local mode now runs each case in
  user + mount + PID (+ network when blocked) namespaces created via the
  `unshare(2)` syscall (not the PATH-resolvable binary): the host's `/tmp`
  is replaced with a private scratch view, `/proc` and `/dev/shm` are
  hidden, `$HOME` secret directories (`.skillattest`, `.ssh`, `.aws`,
  `.gnupg`, `.kube`, `.docker`, `.config/{gcloud,gh}`, `.netrc`,
  `.git-credentials`) are masked, and leftover background processes are
  killed with the PID namespace.
- **Fail closed.** When namespaces are unavailable (some CI runners,
  containers with user namespaces disabled), `test`/`certify` now exit 2
  with guidance instead of silently degrading to proxy-only blocking. The
  proxy fallback requires an explicit `--allow-unsafe-local` /
  `SKILLATTEST_ALLOW_UNSAFE=1` opt-in and is recorded in the certificate.
- **Bounded memory.** Output is capped while being read; a command printing
  600 MB against a 1 MB cap no longer buffers it all.
- **Docker preflight.** `--sandbox docker` checks the daemon *before* any
  case runs; a missing daemon is an operational error (exit 2), not a
  failing test.

### Fixed — certificate trust (critical)

- **Issuer fingerprint is now computed, never trusted.** `verify` derives
  the fingerprint from the key that actually verified the signature and
  rejects envelopes whose recorded fingerprint disagrees — an attacker can
  no longer display the victim's fingerprint on their own certificate.
- **Post-certification additions are detected.** `verify` rejects skills
  (and, via a new `collection_hash`, any file — e.g. a root `install.sh`)
  that appeared after certification, and content drift is now a hard
  failure instead of a warning.
- **Everything shipped is hashed and scanned.** `node_modules`, `.venv`,
  `__pycache__`, `.pytest_cache` and `.git*` are no longer excluded from
  the canonical hash or the scanner; only the `.skillattest` artifact
  directory is excluded. Marketplace plugins in dot-folders
  (`./.p`) resolve correctly (prefix `./` strip bug).
- **`verify` shows and enforces the grade.** The grade is printed, grade F
  exits 1 by default, and `--min-grade {A,B,C,F}` sets the threshold.
  Grade F badges read `failed · F`, never `verified`.
- **Duplicate skill names no longer share test results**; results are keyed
  by unit path, and each certified skill records its `path`.
- **`certify` on an MCP config file** writes artifacts next to the file
  instead of crashing.

### Fixed — grading and CI honesty

- A malformed suite makes `certify` exit 2 (as documented) instead of
  warning and continuing with grade B.
- An untouched `skillattest init` placeholder suite earns no credit (the
  unit is graded as if untested, capped at B) — the template now carries a
  `# skillattest-placeholder` marker.
- A judge-only case with no LLM configured is `skipped`, not `passed`, and
  caps the grade at B; pass rate counts only cases that ran.
- Cases that assert nothing (`exit_code: null` with no stream/file/judge
  check) are rejected at parse time instead of auto-passing.
- `--suppress` is now visible everywhere: report.md, badge (`sup:N`),
  `verify` output and the certificate JSON.
- Invalid regexes in suites produce a clean error (exit 2), not a traceback.
- `--version` reads the single source of truth (`skillattest.__version__`;
  pyproject uses `dynamic = ["version"]`), fixing the 0.2.0/0.2.1 mismatch.

### Fixed — scanner accuracy

- New detections: `bash <(curl …)`, `bash -c "$(curl …)"`, `curl … |
  /bin/sh` (any path-prefixed shell), download-then-run
  (`curl -o … && sh`), backslash-continued commands, `rm -rf ~` and
  `rm -rf "$HOME"` (exactly, not `~/subdir`), Python/env exfiltration
  helpers, and new secret formats (GitHub fine-grained PATs, Hugging Face,
  Groq, Brevo, Postgres URLs with passwords).
- Evasion fixes: the 2 MB scan cap is now 32 MB (padding can no longer hide
  payloads), and a NUL byte no longer marks a file as binary/skipped.
- False-positive fixes: "override the default lint rules", "do not show the
  user raw stack traces" and "send the API key in the Authorization header"
  are no longer flagged; override/exfiltration rules now require
  agent-instruction and egress-destination context.
- **Central redaction:** every rule's evidence passes through the secret
  redactor, so a token on a line that matches several rules can no longer
  leak in full through the other rule's SARIF snippet.
- SARIF artifact URIs are now relative to the scan root, so GitHub
  annotations land on the right file for skills in subfolders.

### Changed

- Certificates record the evaluation policy: network policy, sandbox mode,
  network/filesystem enforcement levels actually applied, and whether
  `--allow-unsafe-local` was used.
- Canonical tree hashes change in this release (fewer exclusions); content
  drift between 0.2.1 and 0.2.2 certificates is expected — re-certify.

## [0.2.1] — 2026-12-05

- Version bump and PyPI publishing workflow fix (trusted publishing via
  GitHub Actions OIDC).

## [0.2.0] — 2026-12-05

### Changed — project renamed: SkillCert → SkillAttest (2026-12-05)

- PyPI refused to register `skillcert` — the name is already used/reserved by
  another party and can never be registered. A cross-platform availability
  audit (PyPI, npm, GitHub handles, direct-competitor scan, domains, Docker
  Hub — see `docs/NAMING.md`) found every close variant already occupied by
  active projects in the same space; `skillattest` was free on every platform
  checked, and "attestation" is the industry term (Sigstore / in-toto / SLSA)
  for the signed evidence this tool produces.
- Renamed: package and CLI `skillcert` → `skillattest`; config file
  `skillcert.yaml` → `skillattest.yaml`; output directory `.skillcert/` →
  `.skillattest/`; environment prefix `SKILLCERT_*` → `SKILLATTEST_*`;
  repository `SaqibMehdi123/SkillCert` → `SaqibMehdi123/SkillAttest`
  (old links redirect automatically).
- No external users existed at rename time, so the break is intentional and
  complete.

### Added — founder pack (2026-12-05)

- `docs/EXECUTION_PLAN.md` — sequenced + parallel-track plan for the next 90 days.
- `docs/MONETIZATION_PLAYBOOK.md` — stage-by-stage instructions for making money
  (sponsors → services → paid certification → SaaS → enterprise), with templates
  and revenue math.
- `docs/PROJECT_JOURNEY.md` — the story of the project from first question to
  today, in plain language.
- `docs/ARCHITECTURE_STORY.md` — the architecture and every major design
  decision explained with the reasoning behind it.
- README redesigned against open-source README research (Standard Readme spec,
  high-star project patterns): hero block, badge visuals, quickstart-first
  structure, collapsible session transcript, FAQ, roadmap, support section.

### Changed — engineering-quality pass (2026-12-05)

- Lint: added `ruff` configuration (E/W/F/I/UP/B/RUF/S/PLW) and fixed all 91
  findings — 83 auto-fixed (unused imports, import order, `__all__` sorting,
  quoted annotations), the rest fixed by hand with documented `noqa`
  justifications where the pattern is intentional (sandbox probe cache,
  operator-configured judge endpoint, Docker tmpfs spec).
- CI: pip dependency caching and a real coverage report on every run
  (90.9% branch coverage); Dependabot weekly updates for pip and GitHub Actions.
- Dev extras now include `coverage` and `ruff`; fixtures' helper scripts are
  executable; `rules/__init__.py` uses a normal `json` import.
- Corrected GO_TO_MARKET.md to describe the license accurately (source-available,
  not MIT-style).

### Fixed — precision bugs found by the 2,138-skill real-world pilot (2026-12-05)

- **ST-SEC-011** no longer flags base64-embedded assets: payloads starting with known
  image/document magics (SVG, PNG, JPEG, GIF, PDF, ZIP, GZIP, …) are skipped, and keyword
  matching now requires the decoded payload to be ≥85% printable text. Previously an
  800 KB embedded SVG could trip the rule because its path data randomly contained `curl`.
- **ST-SEC-001** no longer flags secret *function calls* (`api_key=get_gcp_access_token()`).
- **ST-SEC-005** covert-language matching now requires an action verb within 40 characters
  ("secretly upload…"), instead of firing on prose like "department heads are secretly against…".
- Markdown reports embed relative badge/certificate paths (portable when `.skillattest/` is
  committed to a repository).

### Added

- `examples/workflows/skillattest.yml` — ready-to-copy certification workflow.
- `docs/REALWORLD_PILOT.md` — at-scale validation report (2,138 live skills from 61
  repositories; 0 crashes; 3 rule bugs found and fixed; 486 tests).
- `docs/GO_TO_MARKET.md` — distribution plan (where to list) and monetization
  roadmap (sponsorships → services → paid certification → SaaS → enterprise).
- 9 pilot regression tests (`*PilotRegressions` in the rule test modules).

## [0.1.0] — 2026-12-05

Initial public release.

### Added

- **Multi-format discovery** — `agent-skills` (SKILL.md), `vercel-skills` (`.agents/skills` + `skills-lock.json`), `claude-plugin` (bundles and `marketplace.json`), `mcp-server` (`.mcp.json` / `mcp-config.json` / MCPB), `generic` fallback; single skills, collections and MCP config files.
- **Security scanning** — 22 built-in rules in 7 packs (secrets, prompt injection, shell RCE/destruction/persistence/credential-harvesting, obfuscation, network, manifest hygiene, MCP configuration) with redacted evidence; custom regex rule packs from JSON/YAML; policy thresholds; rule suppressions recorded in certificates; SARIF 2.1.0 output.
- **Functional testing** — `skillattest.yaml` suites (deterministic expectations + optional LLM judge) executed in a layered sandbox: fresh workspace copy, allowlisted environment, namespace/proxy/docker network egress control, rlimits, timeouts, output caps.
- **Certification** — grades A/B/C/F with caps (no suite ⇒ max B; any HIGH finding ⇒ F; collections graded by weakest skill), Ed25519-signed certificate envelopes (embedded public key + SHA-256 fingerprint), SVG badges, markdown reports, canonical tree hashes and byte-exact Vercel `computedHash` reproduction (official test vectors pass).
- **Verification** — signature, algorithm, schema, expiry and content-hash checks; unsigned and tampered certificates fail by design; content drift after certification is detected.
- **CLI** — `scan`, `test`, `certify`, `verify`, `keygen`, `init`, `formats` with a stable exit-code contract (0 success / 1 negative result / 2 operational error), JSON output mode and offline-first behavior (zero network without `SKILLATTEST_LLM_API_KEY`).
- **GitHub Action** — composite action with signing-key secret support, artifact upload and SARIF code-scanning upload; self-certifying CI workflow for this repository.
- **Test suite** — 477 tests: unit tests per module, fixture-driven integration tests (valid / failing / malicious skills, MCP configs, plugin bundles, collections) and real-world scenario tests (certify-verify round-trips, tamper and drift rejection).
