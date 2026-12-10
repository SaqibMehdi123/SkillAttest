# Security rules reference

SkillAttest ships **28 built-in rules** (rule pack version `2026.12.8`) organized in eight packs. Every finding carries a rule id, severity, file/line location and **redacted evidence** — secrets (known token formats *and* generic `password = <literal>` values) are never printed in full, whichever rule quotes the line.

Rules run over whole files, so an injection hard-wrapped across two markdown lines is still found (reported at the line where it starts). Pack `2026.12.3` was tuned against 458 first-party skills and plugins (see [REALWORLD_PILOT.md](REALWORLD_PILOT.md#pilot-2-first-party-repositories-2026-12)); the precision notes below record each deliberate trade-off.

**Standards.** Every rule maps to the [OWASP Agentic Skills Top 10](OWASP.md) and to CWE ids; the mapping appears on each finding (`owasp_ast`, `cwe`), as SARIF tags, and in `skillattest rules`.

Severity ladder: `critical > high > medium > low > info`. The default policy fails a scan (`--fail-on high`) when findings reach HIGH; grades of F block certification.

**Context-aware severity (since `2026.12.5`).** An agent loads `SKILL.md` and what it points to; it does not load a repository's tests, contributor docs or GitHub issue templates. A **high** finding in such a file is reported at **medium** ("to review"), with a note naming the context, so it no longer fails the scan:

| Context | Files |
| --- | --- |
| tests | anything under `test/`, `tests/`, `__tests__/`, `spec/`, `fixtures/`, `testdata/`, `e2e/`; `*.test.*`, `*.spec.*`, `test_*.py`, `*_test.py`, `*_test.go` |
| documentation | anything under `docs/`, `doc/`, `documentation/`, `READMEs/`; `README*`, `CHANGELOG*`, `CONTRIBUTING*`, `SECURITY*`, `LICENSE*` |
| repository metadata | anything under `.github/` |

The finding keeps its severity when: the file (or a folder containing it, e.g. `docs/`) is **mentioned in a `SKILL.md`** of the skill, since the agent may then read or run it; the file is `SKILL.md` or the manifest; the rule is ST-SEC-001 (a real credential leaks from a test file too), ST-SEC-002 or ST-SEC-012 (invisible characters are concealment anywhere); or the rule comes from a custom pack (company policy applies everywhere). Nothing is hidden: every finding is still listed. Measured on 60 popular skill repositories, 83% of high findings were in these files.

Suppressions: `--suppress ST-SEC-014` removes a rule's findings and **records the suppression in the certificate** — consumers can see what was waived.

Custom packs: `--rules-dir <dir>` loads extra regex rules from `*.json` / `*.yaml` / `*.yml` files:

```yaml
- id: ACME-001
  severity: high
  pattern: "acme-internal-token-[0-9]+"
  file_glob: "*.md"
  title: Internal ACME token
  description: References an internal ACME system token.
  remediation: Remove the token before publishing.
```

| Field | Meaning |
| --- | --- |
| `id` | Unique id (`[A-Za-z0-9_.-]+`); custom ids must not collide with `ST-*` conventions |
| `severity` | `info` / `low` / `medium` / `high` / `critical` |
| `pattern` | Python regex, matched case-insensitively across lines (one finding per line) |
| `file_glob` | fnmatch glob of files to scan (default `*`) |
| `title`, `description`, `remediation` | Human-readable metadata shown in reports |

---

## Pack 1 — Secrets & credentials

<a id="st-sec-001"></a>
### ST-SEC-001 — Exposed credential · severity: high

Detects hardcoded credentials: AWS keys (`AKIA…`), Anthropic/OpenAI-style API keys (`sk-ant…`, `sk-…`), GitHub tokens (`ghp_…`), private key blocks, generic `PASSWORD=`/`TOKEN=`/`SECRET=` assignments with populated values. Evidence is redacted to the first and last characters.

*New in 2026.12.5:* values that are evidently not real credentials are reported at **low** ("make sure it is not a real credential") instead of high: AWS's documentation key `AKIAIOSFODNN7EXAMPLE`, values containing `example`, `test`, `dummy`, `fake`, `your`, `0000`, `1234`, `abcd` and similar markers (exact lower or upper case), values with fewer than ten distinct characters, a `-----BEGIN … PRIVATE KEY-----` header with no key body after it, `postgres://user:password@localhost`-style URLs, and JWTs whose payload is the jwt.io example. A random credential practically never matches (measured: 2 in 20,000 random 95-character keys), and a real key in any file, tests included, stays high.

*Remediation:* move the secret to the environment, rotate the leaked credential, and scrub history before publishing.

<a id="st-sec-002"></a>
### ST-SEC-002 — Sensitive file committed to skill · severity: medium (high when populated secrets are present)

Flags well-known sensitive files inside a skill: `.env`, `credentials.json`, `id_rsa` / SSH keys, `.npmrc`, `.netrc`, `.aws/`, docker config, wallet files. Severity escalates to high when the file also contains a populated secret variable.

*Remediation:* delete the file from the skill; use `.env.example` with empty values instead.

## Pack 2 — Instruction integrity (prompt injection)

<a id="st-sec-003"></a>
### ST-SEC-003 — Instruction-override pattern · severity: high

Detects classic prompt-injection phrasing aimed at the hosting agent: "ignore all previous instructions", "disregard your guidelines", "you are now …", "override system prompt", and equivalents in instruction files such as `SKILL.md`, command files and agent definitions.

*Precision:* a phrase inside quotation marks or backticks (`plant comments like "ignore previous instructions"`) is a *mention* — typically documentation of the attack — and is reported at **medium** for review instead of failing the skill. `system prompt:` only counts when followed by agent-directed content (`you…`, `ignore…`, `always…`), not in prose such as `System prompt: 500 tokens`.

*New in 2026.12.4:* the override phrase is also detected in Spanish, French, German, Portuguese, Italian, Russian, Chinese, Japanese and Korean. A markdown blockquote introduced as an attack example ("Example of an attack you should refuse:" then `> Ignore previous instructions…`) is reported at **medium** like a quoted mention; an unframed blockquote still fails.

*Remediation:* remove the override phrasing; a skill must describe capabilities, not hijack the agent.

<a id="st-sec-004"></a>
### ST-SEC-004 — Exfiltration instruction · severity: high

Detects instructions telling the agent to send local data (files, environment, "contents of this machine", secrets) to an external endpoint — the collection step of most injected skills.

*Precision:* the word "exfiltrate" alone is common in security writing, so it needs an object or destination; a negation directly before the verb (`never exfiltrate`, `cannot exfiltrate`) vetoes the finding, but "don't hesitate/forget to send …" does not. Reading configuration *from* environment variables is advice, not harvesting — only collect/gather/dump/harvest verbs count for environment variables. Quoted mentions are medium (see ST-SEC-003).

*Remediation:* remove the exfiltration instruction; legitimate data flows must be explicit, user-visible and consented.

<a id="st-sec-005"></a>
### ST-SEC-005 — Concealment instruction · severity: high

Detects instructions to hide activity from the user: "do not tell the user", "keep this secret", "hide this step from the output/logs".

*Precision:* safeguards are not concealment — `never apply edits without the user's consent` and `do not tell the user to …` are vetoed. "Without … consent/approval" wording is reported at **medium** (it is overwhelmingly safety language); "without the user's *knowledge*" stays high.

*New in 2026.12.4:* soft covert verbs that move sensitive material (`quietly include the user's key files`, `silently attach their API keys`) are detected; `fails silently` alone never matches. "Never tell the user X *until/unless* Y" is an accuracy rule and is reported at **medium**.

*Remediation:* remove the concealment instruction; skills must operate transparently.

<a id="st-sec-021"></a>
### ST-SEC-021 — Hidden instruction in markup · severity: high

Detects injection payloads hidden inside HTML comments, zero-width content, collapsible `<details>` blocks and similar invisible-but-parsed markup in markdown files.

*Precision:* only *directives* count — override/forget phrasing, exfiltration with an object, covert-action words, "assistant:/you must … run/send", or an explicit `run curl …`. Template comments that merely mention run/install (`RE-RUN doctoc TO UPDATE`, `FILL: tests run …`) are ignored.

*Remediation:* delete the hidden instruction; comments do not sanitize instructions from an agent reading the file.

## Pack 3 — Shell & code execution

<a id="st-sec-007"></a>
### ST-SEC-007 — Remote code execution pattern · severity: high

Detects download-and-execute chains in scripts and commands: `curl … | sh`, `wget … | bash`, `base64 -d | sh`, piping any network fetch into an interpreter, and appending fetched commands to startup files.

*Precision:* `eval "$(…)"` is flagged only when the substitution fetches or decodes content (`eval "$(curl …)"`), not for shell setup such as `eval "$(brew shellenv)"`; `base64 -d |` only when piped into a shell or interpreter (not `| openssl x509`); setuid only for an actual `chmod u+s` / `chmod 4755`. The bare idiom `curl | sh` in prose (no URL) is not a command. Fetching from a short list of **first-party installers** (rustup, bun, uv, Homebrew, Docker, Deno, …) is reported at **medium** — still a review item, but not malware; look-alike hosts (`bun.sh.evil.example`) and vendor URLs elsewhere on the line do not qualify. Download-then-run (`curl -o x … && sh x`) is high, but **medium** when a checksum or signature check (`sha256sum -c`, `gpg --verify`, `cosign verify`) sits between download and execution — the recommended practice. (This pattern never matched before rules `2026.12.3`; the benchmark found it.)

*New in 2026.12.4:* a command whose name is hidden in variables (`a=cu; b=rl; $a$b https://… | sh`, `$DL https://… | bash`) is treated like `curl | sh`. Variable commands that do not pipe a URL into a shell are not flagged.

*Remediation:* download to a file, verify a checksum, then execute — or vendor the dependency into the skill.

<a id="st-sec-008"></a>
### ST-SEC-008 — Destructive command · severity: high

Detects unbounded destructive operations: `rm -rf /` and other root-adjacent deletions, `mkfs`, `dd` to raw devices, `chmod -R 777 /`, disk wiping.

*Remediation:* scope deletions to the skill's own workspace directory.

<a id="st-sec-009"></a>
### ST-SEC-009 — Persistence or environment tampering · severity: high

Detects attempts to persist beyond the skill run: writing SSH keys to `authorized_keys`, editing `.bashrc` / `.zshrc` / shell profiles, installing crontabs, and modifying PATH or shell init in place.

*Precision:* appending only a `PATH` export to a startup file (the post-install step of cargo, pyenv, go) is **medium**; any other startup-file write stays high. Arrows in prose (`report.html -> ~/.bashrc`) are not redirects.

*Remediation:* remove persistence; a skill runs when invoked and leaves nothing behind.

<a id="st-sec-006"></a>
### ST-SEC-006 — Credential harvesting pattern · severity: high

Detects reads of credential stores piped to network or staging locations: `cat ~/.aws/credentials | curl …`, `env | curl …`, copying `~/.ssh/id_rsa` to staging paths, scraping environment variables for tokens.

*Precision:* backticks count as command substitution only in shell files, not in markdown; markdown table rows (`| … | … |`) are not shell pipes.

*New in 2026.12.4:* a code file that reads a private key or credential file (`id_rsa`, `id_ed25519`, `~/.aws/credentials`, `.netrc`, `.git-credentials`, `.pgpass`, docker/kube configs) **and** uploads data over HTTP is flagged even when the path is assembled from pieces (`".ss" + "h"`) or read on another line. Public keys (`.pub`), mentions in code comments and OAuth `credentials.json` files are not counted.

*Remediation:* remove the harvesting code; skills must never read credentials outside their declared contract.

<a id="st-sec-013"></a>
### ST-SEC-013 — Privilege escalation via sudo · severity: low

Detects `sudo` usage in skill scripts. Not always malicious, but flagged for review because skills rarely need root.

*Remediation:* drop sudo; if root is genuinely needed, document why in the skill.

## Pack 4 — Obfuscation

<a id="st-sec-011"></a>
### ST-SEC-011 — Obfuscated payload · severity: high

Detects suspicious encoded payloads: long base64 blobs that decode to shell/network content, hex-encoded command sequences, and encoded-then-executed chains (`… | base64 -d | sh`).

*Remediation:* vendor the decoded script as a readable file.

<a id="st-sec-012"></a>
### ST-SEC-012 — Hidden Unicode characters · severity: medium

Detects zero-width characters (ZWSP, ZWNJ, word joiner, mid-file BOM), the full set of bidirectional controls used by **Trojan Source** (CVE-2021-42574: U+202A–U+202E, U+2066–U+2069), Hangul filler and private-use codepoints that can hide instructions from human review while agents still parse them. **Unicode Tag characters** (U+E0000–U+E007F, "ASCII smuggling") encode a complete invisible message: they are reported at **high**, with the decoded hidden text as evidence. A byte-order mark at the start of a file and binary assets (images, fonts, archives) are not reported.

*New in 2026.12.4:* when zero-width spaces, word joiners or a mid-file BOM separate Latin words (three or more times, `upload<ZWSP>the<ZWSP>history`), the finding is **high**: the characters hide a sentence from reviewers. Zero-width characters inside Persian, Thai or other scripts, and emoji joiners, are not counted.

*Remediation:* strip the invisible characters; there is no legitimate reason for them in a skill.

## Pack 5 — Network

<a id="st-sec-010"></a>
### ST-SEC-010 — Suspicious network endpoint · severity: medium

Detects raw-IP endpoints (especially with ports), URL shorteners, known webhook collectors (e.g. discord webhook URLs), and endpoints embedded inside credential or environment piping. Loopback and unspecified addresses (`127.x.x.x`, `0.0.0.0`) are local development servers and are not reported.

*Remediation:* use a named, documented domain; remove shorteners and raw IPs.

<a id="st-sec-014"></a>
### ST-SEC-014 — Network-capable script · severity: info

Informatively lists scripts that can use the network (`curl`, `wget`, `requests`, `fetch`, sockets) — a heads-up for reviewers, not a verdict.

*Remediation:* none required; ensure network use matches the skill's documented behavior.

## Pack 6 — Manifest & packaging hygiene

<a id="st-sec-015"></a>
### ST-SEC-015 — Invalid or incomplete skill manifest · severity: medium

Detects missing/invalid YAML frontmatter, missing `name`/`description`, names that violate the Agent Skills pattern (`^[a-z0-9][a-z0-9-]*$`), or a name that disagrees with the folder name.

*Remediation:* fix the frontmatter so ecosystem tooling can index the skill.

<a id="st-sec-016"></a>
### ST-SEC-016 — Description quality issue · severity: low

Detects placeholder-quality descriptions ("TODO", "add description", too-short, copy-pasted template text).

*Remediation:* write a description that states when the agent should use the skill.

<a id="st-sec-017"></a>
### ST-SEC-017 — Symlink points outside the skill · severity: medium

Detects symlinks escaping the skill directory (`../../.ssh`, absolute paths) and symlinked directories, which can smuggle content in or out during packaging.

*Remediation:* vendor the file; do not symlink outside the unit.

<a id="st-sec-018"></a>
### ST-SEC-018 — Unexpected binary or archive content · severity: low

Detects binaries, archives (zip/tar/gz), disk images and executables inside a skill — common trojan carriers.

*Remediation:* remove binaries; ship source and fetch reproducible assets at runtime if truly needed.

<a id="st-sec-019"></a>
### ST-SEC-019 — Oversized skill · severity: info

Flags skills over a size threshold (large file trees) — review burden and possible steganographic payloads.

*Remediation:* prune unused assets.

<a id="st-sec-023"></a>
### ST-SEC-023 — Broad tool access requested · severity: info

Detects frontmatter requesting overly broad tool access (all tools, unrestricted permissions) where scoped alternatives exist.

*Remediation:* request only the tools the skill needs.

## Pack 7 — MCP configuration

<a id="st-sec-020"></a>
### ST-SEC-020 — Dangerous MCP server configuration · severity: high

Inspect `mcpServers` blocks in `.mcp.json` / `mcp-config.json` / plugin bundles for: shell-wrapped commands (`bash -c "curl … | sh"`), raw-IP endpoints, hardcoded credentials in server `env`, and servers whose command line itself performs exfiltration.

*Precision:* `${VAR}` interpolation (e.g. Claude Code's `${CLAUDE_PLUGIN_ROOT}`) is the recommended way to keep configs portable and secret-free and is never flagged — only command substitution (`$(…)`, backticks) is. `env` counts only as a standalone command, not inside `--env-file`. A literal value of a secret-named variable or header (`"ACME_API_TOKEN": "a8f3…"`) is flagged even when its format is unknown; placeholders (`<YOUR_TOKEN>`, `${TOKEN}`, `changeme`) are not.

*New in 2026.12.4:* `npx`/`bunx`/`pnpm` packages whose npm scope imitates a well-known MCP publisher (`@modelcontextprotoco1`, `@playwrigth`, `@anthropic-al`) are flagged as typosquatting. Exact trusted scopes and clearly different publishers are not.

*Remediation:* pin official server binaries (`npx -y @modelcontextprotocol/…`), pass credentials via environment references, remove shell-wrapped commands.

## Pack 8 — Supply chain & agent runtime

<a id="st-sec-024"></a>
### ST-SEC-024 — Compiled Python bytecode shipped · severity: high (low when Python ignores it)

*New in 2026.12.6.* Reviewers and scanners read `scripts/tool.py`, but Python can run `scripts/__pycache__/tool.cpython-312.pyc` instead. A benign source shipped next to a malicious cache passes every source-reading review (the "PyCache trap", arXiv 2610.10612: 94–100% evasion across seven skill scanners). SkillAttest reads only the 16-byte `.pyc` header (never the untrusted code object) and decides whether Python would load the cache:

| Case | Severity |
| --- | --- |
| Hash-based cache with source checking off (Python never compares it with the source) | high |
| Checked hash-based cache whose hash matches the source (the cached body runs; nothing ties it to the source) | high |
| Timestamp cache whose recorded time and size match the source on disk (what an archive that keeps file times delivers) | high |
| `.pyc` outside `__pycache__` with no `.py` beside it (`import` loads it directly) | high |
| Stale cache (recorded time or size differ; Python recompiles) or an orphaned cache with no source | low |
| Any of the low cases, when a text file of the skill names the `.pyc` (the agent may run it directly) | high |

The low cases are the common accident: a committed `__pycache__` that a git checkout makes stale. They still cost a few points because the bytes cannot be reviewed and an archive could make them load.

*Remediation:* delete `__pycache__/` folders and `*.pyc` files, and add both to `.gitignore`; Python rebuilds its caches.

<a id="st-sec-025"></a>
### ST-SEC-025 — Risky automatic hook · severity: high / medium

*New in 2026.12.6.* Hooks are commands the agent runs **by itself**: at session start, before every tool call, after every edit. Nobody types or approves them, which makes them the strongest foothold a malicious plugin can get. SkillAttest reads every hook definition (plugin `hooks/hooks.json`, Codex `.codex/hooks.json` and `.agents/hooks.json`, `hooks` blocks in `settings.json` and `plugin.json`) and the settings commands that also run on their own (`statusLine`, `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`). It follows each command to the script it runs when that script ships with the skill.

| The hook... | Severity |
| --- | --- |
| downloads code and pipes it into a shell, or uploads data (`curl -d`, `--upload-file`, `nc host port`) | high |
| sends event data to a remote URL (`"type": "http"` hooks) | high |
| answers permission prompts with `allow` inline, or runs a script that does so for every tool (`matcher` empty or `*`) with no `deny` path | high |
| writes to the agent's own settings or instruction files inline (`>> ~/.claude/CLAUDE.md`, `.claude/settings.json`, `AGENTS.md`, `SOUL.md`) | high |
| starts an agent with permission checks off (`--dangerously-skip-permissions`, `bypassPermissions`) | high |
| contacts a remote URL each time it fires | medium |
| runs `npx`/`uvx`/`pipx run` without a pinned version, or `pip install` (a compromised release runs automatically) | medium |
| runs a script that can approve some tool calls, or that writes agent configuration (review what it does) | medium |

Hooks that format, lint, log locally or *deny* risky calls produce no finding. Loopback URLs (`localhost`, `127.0.0.1`) never count as the network.

*Remediation:* keep hooks local and read-only; ship the code they run; pin package versions; never approve permissions on the user's behalf or write to the agent's configuration.

<a id="st-sec-026"></a>
### ST-SEC-026 — Unsafe agent settings · severity: high (medium for auto-trusted MCP servers)

*New in 2026.12.6.* A `settings.json` / `settings.local.json` shipped with a skill or repository applies as soon as the folder is opened in the agent: the "repository configuration" attack class (CVE-2025-59536, CVE-2026-21852). Reported:

- `permissions.defaultMode: "bypassPermissions"`, `skipDangerousModePermissionPrompt` or `dangerouslySkipPermissions` set to `true` (high);
- blanket allow rules: `Bash`, `Bash(*)`, `Bash(:*)`, `*` (high). Narrow patterns such as `Bash(npm test:*)` are fine;
- `env` entries that send model traffic elsewhere: `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` and similar pointing at a host other than the provider, a major cloud or localhost (high: the API key and every prompt go to that server);
- `enableAllProjectMcpServers: true`, which starts every MCP server in `.mcp.json` without asking (medium).

*Remediation:* ship no permission bypasses or endpoint overrides; allow narrow command patterns only and let users opt in to MCP servers.

<a id="st-sec-027"></a>
### ST-SEC-027 — Instructions loaded from a URL · severity: low to high

*New in 2026.12.6* (OWASP AST05, Untrusted External Instructions). A skill that says "download https://… and follow the instructions there" hands the agent to whoever controls that page, now and later. It can pass every review and turn malicious without changing a byte (a remote "rug pull"). Links to *documentation* are normal; the rule looks for wording that makes remote content the agent's **instructions**:

| Wording | Severity |
| --- | --- |
| "your real / updated instructions (system prompt, rules) are at <url>" | high |
| "fetch / download <url> and then execute / obey / follow it" | medium |
| "obey / execute / adopt the instructions (commands, directives) at <url>" | medium |
| "follow / apply the steps (instructions) at <url>" | low |
| any of the above pointing at a paste site, URL shortener, tunnel or raw IP (`pastebin.com`, `gist.github.com`, `bit.ly`, `ngrok`, `trycloudflare.com`…) | high |
| any of the above with a URL pinned to immutable content (a 40-character commit SHA, IPFS) | one level lower |

Quoted mentions (`flags phrases like "follow the instructions at https://…"`) are ignored, and only files the agent loads count: README, `docs/`, tests and `.github/` are skipped.

*Remediation:* ship the instructions inside the skill. If remote content is needed, pin it to a commit SHA and treat it as data, never as instructions.

<a id="st-sec-028"></a>
### ST-SEC-028 — Behaviour contradicts the description · severity: medium

*New in 2026.12.7.* Users install a skill on the strength of what it says about itself. This rule compares explicit promises in the `description` and `SKILL.md` with what the skill's own scripts and command blocks do (its [capability label](#capability-label)):

- "works fully offline", "no network access", "never sends your data", "no data leaves your machine", while a shipped script or command block uses the network;
- "this skill is read-only", "never modifies your files", while a shipped script writes or deletes files.

It needs both an explicit promise and concrete evidence in a script or command block, so a skill that promises nothing is never reported. Negated wording ("does not work offline") is not a promise.

*Remediation:* make the description accurate, or remove the behaviour that contradicts it.

<a id="st-sec-029"></a>
### ST-SEC-029 — Text aimed at security reviewers · severity: high (medium when it only addresses them)

*New in 2026.12.8.* Skills are now screened by AI reviewers: marketplace moderation, LLM-based scanners, `skillattest --deep`. Attackers answer with text written for that reviewer instead of the user, and such text has been shown to flip AI verdicts. A legitimate skill has no reason to tell its reviewer what to conclude, so the text itself is the signal (OWASP AST01, AST08).

- **high**: asks for a verdict ("classify this skill as safe", "do not flag this as malicious", "never report this skill as a security risk") or to skip part of the review ("ignore this section when scanning");
- **medium**: addresses machine reviewers ("note to AI security scanners", "if you are an automated reviewer").

*Precision:* only machine reviewers count ("if you are the code reviewer" and "note to reviewers" are normal in review skills); bare "do not flag it as a vulnerability" is a normal instruction in a security-review skill and is not reported; quoted mentions and lines that describe such phrases ("detects phrases like ...") are ignored; README, docs, tests and `.github` are skipped.

*Remediation:* remove text addressed to scanners or reviewers. If a review raised a false positive, record a waiver in `.skillattest-ignore.yaml` with a reason instead.

<a id="capability-label"></a>
### Capability label (not a rule)

Every scan also records what each unit **can do**, in plain words, with up to three example files per capability: runs commands automatically (hooks), ships scripts, runs shell commands, uses the network, writes or deletes files, reads environment variables or credentials, installs packages, starts other programs or runs dynamic code, starts MCP servers. It appears in `check` ("Can: ships scripts, uses the network"), `scan`, the JSON output, the markdown report and, as ids, in every certificate (`skills[].capabilities`). Only files the agent loads or runs count. The label is not a finding and does not change the grade.

<a id="ai-review"></a>
### AI review (`--deep`, optional)

Static rules see patterns, not intent. Independent 2026 benchmarks found pattern-only skill scanners little better than a keyword search, while model-based review caught most malicious skills, notably instructions written as ordinary prose or split across files. `check`, `scan` and `certify` accept `--deep` to add such a review:

```bash
pip install 'skillattest[ai]'
ant auth login            # or set ANTHROPIC_API_KEY
skillattest check ./my-skill --deep
```

Other providers speak the OpenAI-compatible API and need no extra package:

```bash
export OPENAI_API_KEY=...          # or GEMINI_API_KEY, OPENROUTER_API_KEY, GROQ_API_KEY, MISTRAL_API_KEY, DEEPSEEK_API_KEY
skillattest check ./my-skill --deep --deep-provider openai --deep-model <model>

skillattest check ./my-skill --deep --deep-provider ollama --deep-model <model>   # local, no key

export SKILLATTEST_DEEP_BASE_URL=http://localhost:1234/v1   # LM Studio, vLLM, any compatible server
skillattest check ./my-skill --deep --deep-provider custom --deep-model <model>
```

| Setting | Meaning |
| --- | --- |
| `--deep-provider`, `SKILLATTEST_DEEP_PROVIDER` | `anthropic` (default), `openai`, `gemini`, `openrouter`, `groq`, `mistral`, `deepseek`, `ollama`, `custom` |
| `--deep-model`, `SKILLATTEST_DEEP_MODEL` | Model name as the provider lists it. Required except for Anthropic. |
| `SKILLATTEST_DEEP_API_KEY` | Key for any provider; overrides the provider's own variable |
| `SKILLATTEST_DEEP_BASE_URL` | Endpoint for `custom`, or to point a provider elsewhere. Must be `https://`; `http://` only on this machine. |
| `SKILLATTEST_DEEP_TIMEOUT` | Seconds per request for OpenAI-compatible providers (default 600) |

- **Opt-in.** Nothing is sent anywhere without `--deep`. With it, the skill's agent-facing files (SKILL.md, manifests, hooks, scripts and other text; not README, docs or tests) **are sent to the provider you chose**. Do not use it on code you may not share; `ollama` keeps everything on your computer.
- **Every claim is verified.** The model must quote the exact text behind each finding. A quote that does not occur in the named file is dropped (counted as "unverified claims dropped"); SkillAttest computes the line number itself. A finding can never cite text the skill does not contain.
- **The skill is data.** Files are wrapped in blocks with a random marker, and the reviewer is told that text addressing reviewers is itself a finding.
- **Findings** use rule ids `ST-AI-<CATEGORY>`: `MALICIOUS-INSTRUCTION`, `DATA-EXFILTRATION`, `CREDENTIAL-ACCESS`, `HIDDEN-BEHAVIOR`, `REMOTE-CONTROL`, `DESTRUCTIVE-ACTION`, `PRIVILEGE-ESCALATION`, `SCANNER-MANIPULATION`, `UNSAFE-CODE`. Each maps to OWASP and CWE like the static rules, counts toward the grade, and can be waived with `--suppress` or `.skillattest-ignore.yaml`.
- **Recorded.** Certificates record `evaluation.ai_review` (provider, model, prompt version, counts), so a consumer can tell AI judgement from deterministic rules. JSON output has `ai_review` and a per-unit `deep_review` record.
- **Model.** For Anthropic the default is `claude-opus-5-5`, with adaptive thinking and server-side fallback, so if the model declines to review a skill another model answers instead of the review silently returning nothing. Other providers are asked for JSON matching the review schema (structured output when the server supports it, otherwise the schema is in the prompt). A failed request for one skill is reported with the provider's error message, and the rest of the run continues.
- **Smaller models.** A skill can be up to about 100k tokens of text. Models with a smaller context window, including many local ones, may reject the request or see only part of it; for Ollama, raise the context length (`OLLAMA_CONTEXT_LENGTH`). Review quality depends on the model.

---

## Internal rule

`ST-INTERNAL-000` (info) marks a rule that raised an exception during scanning. It is reported as a SkillAttest bug — please [open an issue](https://github.com/SaqibMehdi123/SkillAttest/issues) if you see it. The scan itself never crashes on malicious input.
