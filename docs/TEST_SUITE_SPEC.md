# Test suite specification (`skillattest.yaml`)

A functional test suite proves a skill **works as documented**. It is a small YAML (or JSON) file that lives next to the skill; each case runs a command inside an isolated sandbox and asserts deterministic expectations about the exit code, output and produced files.

`skillattest init <skill-dir>` scaffolds one; `skillattest test <skill-dir>` runs it; `skillattest certify` requires one for a grade above B.

**Grade A minimum.** Passing is not enough on its own: an A needs at least
**3 cases** that ran, at least **2** of them running one of the skill's own
code files (a script in `scripts/`, `bin/`, `tools/`, or any `.py`, `.js`,
`.sh` and similar file it ships), and at least **1** of those checking what
the code produced (`contains` or `matches` on stdout, stderr or a file, or a
judge criterion). Commands that only look at a file (`cat`, `grep`, `test -f`)
do not count as running it, and an exit code alone does not count as checking
output. When a suite falls short, `check` and `certify` say exactly what is
missing. Skills made only of instructions have no code to run, so their best
grade is B.

## File locations

SkillAttest looks for the suite in this order (first hit wins):

```
skillattest.yaml   skillattest.yml   skillattest.json
tests/skillattest.yaml   tests/skillattest.yml   tests/skillattest.json
```

JSON files use the identical structure — use them when fixture content needs exotic characters.

## Full example

```yaml
suite: text-reverser
description: Functional tests proving the text-reverser skill works as documented.

cases:
  # 1. plain stdout assertion
  - name: reverses plain text
    run: python3 scripts/reverse.py --text hello
    expect:
      exit_code: 0
      stdout:
        contains: olleh
      stderr:
        not_contains: error

  # 2. file assertions — the command writes inside the sandbox
  - name: writes an output file when asked
    run: python3 scripts/reverse.py --text skillattest --out out.txt
    expect:
      exit_code: 0
      files:
        out.txt:
          contains: tsettalliks

  # 3. error paths have exit codes too
  - name: rejects empty input
    run: python3 scripts/reverse.py --text " "
    expect:
      exit_code: 2
      stderr:
        contains: empty input

  # 4. fixture files staged into the sandbox before the run
  - name: reverses a file
    run: python3 scripts/reverse.py --file input.txt
    files:
      input.txt: "hello world"
    expect:
      exit_code: 0
      stdout:
        contains: dlrow olleh

  # 5. LLM-judged output (optional; runs only when SKILLATTEST_LLM_API_KEY is set,
  #    otherwise the case is skipped and the grade is capped at B)
  - name: explains itself clearly
    run: python3 scripts/reverse.py --explain
    expect:
      exit_code: 0
      judge:
        criterion: "The output explains string reversal accurately and mentions the input."
        threshold: 0.8
```

## Reference

### Top level

| Key | Type | Required | Meaning |
| --- | --- | --- | --- |
| `suite` | string | no | Suite name (defaults to the directory name) |
| `description` | string | no | Shown in reports |
| `cases` | list | yes | The test cases (may be empty) |

### Case

| Key | Type | Required | Meaning |
| --- | --- | --- | --- |
| `name` | string | yes | Case label (must be non-empty) |
| `run` | string | yes | Shell command, executed with the sandbox root as cwd |
| `env` | map | no | Extra environment variables for this case only (applied on top of the allowlist) |
| `files` | map | no | Files written into the sandbox before the run (`name: content`) |
| `timeout` | number | no | Per-case wall-clock timeout in seconds (default 10, via `--timeout`); capped by the operator's `--max-case-timeout` (default 300) |
| `network` | `block\|allow` | no | Per-case network policy (default from `--network`, normally `block`) |
| `expect` | map | no | Expectations (below) |

### Expectations

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `exit_code` | int or null | `0` | Expected process exit code; `null` disables the check |
| `stdout` / `stderr` | map or string | — | `contains` / `not_contains` (string or list), `matches` (regex, Python syntax, multiline). A bare string means `contains`. |
| `files` | map | — | Expected files after the run. Per file: `exists` (bool, default true), `contains`, `not_contains`, `matches`; a bare string means `contains`, `false` asserts absence. |
| `judge` | map | — | `criterion` (required): what "good output" means; `threshold` (0.0–1.0, default 0.8): minimum score. Judged output = stdout + stderr. |

A case **passes** only when every expectation holds; a timeout is a failure. A suite must define at least one case (`cases: []` is an error, exit 2), and a case must assert something (`exit_code: null` with no other expectation is rejected).

`expect.files` only ever reads **regular files inside the sandbox**: if the command leaves a symlink pointing outside the sandbox, a FIFO or a device at that path, the check fails instead of reading it.

## Sandbox semantics

Each case executes with:

- a **fresh copy** of the skill directory in a temp location (everything except `.skillattest/`; the original is never modified, and the copy is deleted afterwards) — plus this case's `files` staged in. Symlinks are never followed out of the skill: relative links inside the skill are kept, absolute or escaping links are dropped;
- cwd = the copy, `HOME` = the copy, `TMPDIR` = the copy, `SKILLATTEST_SANDBOX=1`;
- an **allowlisted environment**: only `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`, `TERM`, `SYSTEMROOT` plus this case's `env` survive — parent API keys and CI tokens are stripped;
- blocked network egress (Linux network namespace; Docker mode for container isolation — see [ARCHITECTURE.md](ARCHITECTURE.md)). Without namespace support, `test`/`certify` refuse to run (exit 2) unless `--allow-unsafe-local` explicitly accepts proxy-only blocking;
- rlimits (NOFILE 256, FSIZE 32 MiB, AS 2 GiB), 1 MiB output cap, process-group kill on timeout.

If your skill genuinely needs the network for a case, set `network: allow` on **that case only** and say so in its name — reviewers (and the report) will see it.

## YAML subset note

Suites are parsed by SkillAttest's built-in dependency-free YAML parser, which supports: nested mappings, lists (`- item` and `- key: value` styles), quoted/bare scalars, ints/floats/bools/null, JSON-style flow values (`{…}`, `[…]`), block scalars (`key: |`), and `#` comments. As in YAML, `#` starts a comment only at the beginning of a value or after whitespace — `contains: C#` and `run: ./x --tag a#b` keep their `#`. Anything beyond that: write the suite as `skillattest.json` — same schema, first-class support.

## Judging

The optional LLM judge scores captured output against your criterion (0.0–1.0) and its reasoning is recorded per case. Configuration:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SKILLATTEST_LLM_API_KEY` | *(unset)* | **No key ⇒ no judge, no network.** Judge cases are skipped and the grade caps at B. |
| `SKILLATTEST_LLM_BASE_URL` | `https://api.openai.com/v1` | Any OpenAI-compatible `/chat/completions` endpoint (vLLM, Ollama shims, LM Studio, gateways) |
| `SKILLATTEST_LLM_MODEL` | `gpt-4o-mini` | Model name |
| `SKILLATTEST_LLM_TIMEOUT` | `30` | Request timeout (seconds) |

The certificate records `evaluation.mode = deterministic+llm-judge` (and the model) whenever a judge actually ran, so consumers can distinguish judged from deterministic evaluations.
