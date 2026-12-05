# Contributing

SkillAttest is a security tool: contributions are held to a high bar for correctness, determinism and offline behavior. Before you start, read [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md) — especially the invariants (scanning never executes skill code; rules are crash-bounded; no network without an explicit key).

## Development setup

```bash
git clone https://github.com/SaqibMehdi123/SkillAttest.git
cd SkillAttest
pip install -e .[dev]        # runtime dep: cryptography; dev dep: pytest

python -m pytest tests/      # 486 tests, fully offline
```

Requirements:

- Python 3.10+ (CI runs 3.10 / 3.12 / 3.13).
- Tests must pass with **no** `SKILLATTEST_LLM_API_KEY` set (offline-first is part of the contract).
- No new runtime dependencies without a compelling reason — the single-dependency footprint is a design goal.
- Run `python -m pytest` before every push; CI runs the same suite plus a self-certification job.

## Project layout

```
src/skillattest/
  cli.py pipeline.py api.py config.py errors.py yamlite.py
  formats/      # discovery adapters (SkillUnit)
  security/     # rules/ packs + scanner + models
  testing/      # suite, sandbox, runner, judges, hash
  cert/         # signer, models (payload/grading/verify), badge
  report/       # console, sarif, markdown
tests/          # unit + integration + real-world scenarios, fixtures in tests/fixtures/
docs/           # specifications
```

## Adding a security rule

1. Pick the right pack in `src/skillattest/security/rules/` (or add a new module and register it in `rules/__init__.py`).
2. Implement the rule as a `Rule` subclass: set `id` (next free `ST-SEC-0NN`), `severity`, `title`, `description`, `remediation`, and implement `check(ctx)` returning findings via `ctx.finding(self, file=…, line=…, evidence=…)`.
   - **Redact secrets in evidence** — truncate, never print full credentials.
   - **Never raise** — return findings; the scanner converts exceptions to internal findings, but a rule that crashes on hostile input is still a bug.
   - Tune for precision: a rule that fires on every skill gets suppressed, and then it protects no one.
3. Add tests in `tests/` using the helpers in `rules_helpers.py` and attack strings in `attack_strings.py`: positive cases (must fire), negative cases (must stay silent on legitimate code), and malformed-input cases (must not crash).
4. Document the rule in [RULES.md](RULES.md) with an anchor (`<a id="st-sec-0nn"></a>` — SARIF `helpUri` deep-links to it).
5. Bump `RULES_VERSION` in `rules/__init__.py` (calendar format `YYYY.MM.N`).

## Adding a skill format

1. Write a loader in `src/skillattest/formats/` returning a `SkillUnit` (see `base.py` for the contract; use `_collect_files` so exclusions stay consistent).
2. Wire it into `discover_skills` at the right precedence level and add it to `FORMAT_LABELS`.
3. Add a fixture repository under `tests/fixtures/` and discovery tests in `tests/test_formats.py`.

## Adding a certificate or suite feature

Certificate payload changes require: updating [CERTIFICATE_SPEC.md](CERTIFICATE_SPEC.md), `cert/models.py` (payload build + verify), and round-trip tests. Test-suite format changes go through `testing/suite.py`, [TEST_SUITE_SPEC.md](TEST_SUITE_SPEC.md) and `skillattest init`'s template. Both formats are **versioned contracts** — additive changes only within `v1`; breaking changes need a new schema id and a migration note in the changelog.

## Commit style and PRs

- Commits: conventional style (`feat:`, `fix:`, `docs:`, `test:`, `chore:`), imperative mood.
- PRs: describe the change, link tests, and note any doc/spec updates. New rules or formats without tests and docs will be asked for both.
- Never commit signing keys or real secrets; the malicious fixtures under `tests/fixtures/` use obviously fake credentials and reserved example domains only.

## Reporting security issues

See [SECURITY.md](SECURITY.md) — use private security advisories for scanner bypasses; include the sample (fake credentials only) so it can become a regression fixture.

## License

Contributions are accepted under the project's license (see [LICENSE](../LICENSE)); by submitting a change you agree to license it under those terms.
