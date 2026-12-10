# SkillAttest benchmark

A reproducible measure of how well a scanner separates **malicious** agent
skills from **legitimate** ones. Results: [RESULTS.md](RESULTS.md).

## What is measured

Each sample is a complete, minimal skill (a `SKILL.md` folder or an MCP config).

- **Labelled corpus** ([corpus.py](corpus.py)) — malicious samples, each
  exercising one documented attack technique (remote code execution, reverse
  shells, credential theft, persistence, prompt injection, hidden Unicode,
  leaked keys, dangerous MCP configs), and benign samples that *look*
  suspicious to a naive scanner (security documentation, installers, configs).
- **First-party corpus** ([external.json](external.json), optional) — every
  skill, plugin and MCP config in five widely used repositories at pinned
  commits. All are assumed benign, so every block is a false alarm.

Two verdicts are recorded for every sample:

| Verdict | Meaning | SkillAttest |
| --- | --- | --- |
| **block** | the tool fails the skill; a CI gate stops it | grade F, or the scan fails the default policy |
| **flag** | the tool at least asks a human to review it | any medium-or-higher finding |

From these: *attacks blocked* (recall), *benign wrongly blocked* (false
alarm rate), precision and F1.

## Honesty rules

- Samples whose id ends in `-hard` are included **because** SkillAttest
  handles them badly today: evasions it misses (commands assembled from
  variables, instructions in other languages, paraphrased exfiltration,
  typosquatted packages) and legitimate skills it wrongly blocks. They stay in
  the corpus until they are fixed — removing a sample to improve a number is
  not allowed.
- When a sample drives a rule change, it no longer measures anything unseen:
  its note says so ("fixed in 0.5.0"), held-out variants of the technique go
  into the unit tests (for example `tests/test_detection_0_5.py`), and new
  unseen evasions are added so the corpus keeps showing real gaps.
- Fake credentials are assembled at runtime and are obviously not real.
- The first-party commits are pinned; bumping them is a deliberate change.

## Run it

From the repository root, with SkillAttest installed (`pip install -e .`):

```bash
python -m benchmarks.run                                   # summary
python -m benchmarks.run --markdown benchmarks/RESULTS.md  # full report
python -m benchmarks.run --external                        # + first-party repos (downloads ~70 MB)
```

## Public labelled datasets

Our own corpus is small and written by us. Independent datasets test what we
did not anticipate. `--dataset` scores any dataset laid out as
`<malicious|malware|benign>/<skill>/...`, reading samples in place (they are
never executed and nothing is copied into this repository):

```bash
python -m benchmarks.run --dataset path/to/Dataset/Skills --dataset-name MalSkillBench --jobs 4
python -m benchmarks.run --dataset path/to/Dataset/Skills --dataset-limit 500   # quicker, evenly spaced subset
```

| Dataset | Size | Notes |
| --- | --- | --- |
| [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) ([paper](https://arxiv.org/abs/2606.07131)) | 3,944 malicious, 4,000 benign `SKILL.md` skills | Layout works as is (`Dataset/Skills/{malware,benign}`). The authors state it is for academic research use only, so its samples are never redistributed here. Some paths contain `:`, which Windows cannot check out: run it on Linux or macOS. |

The [Benchmark on a public dataset](../.github/workflows/benchmark-dataset.yml)
workflow (manual, `workflow_dispatch`) clones MalSkillBench at a pinned commit on
a Linux runner, scores it and attaches the results to the run.

## Compare another scanner

Any tool with a command line can be added; `{path}` is replaced with the
sample folder. The exit code is read as: **0** pass, **1** block, **3** flag
for review only, **anything else** the tool could not scan the sample. Samples
a tool could not scan show as "not scanned" and are counted in the report, so
a crash never looks like a catch.

```bash
python -m benchmarks.run --tool "other-scanner=other-scanner scan {path}" --markdown /tmp/compare.md
```

Wrap tools whose exit codes mean something else in a small script, like
[adapters/cisco_skill_scanner.py](adapters/cisco_skill_scanner.py) does for
Cisco skill-scanner. Please publish the exact command and tool version with
any comparison. Our own comparison is in [COMPARISON.md](COMPARISON.md).

## Regression gate

`tests/test_benchmark.py` runs the corpus on every CI build and fails if
SkillAttest blocks fewer attacks, flags fewer attacks, or wrongly blocks or
flags more benign skills than [baseline.json](baseline.json) allows. When a
change genuinely improves the numbers, update the baseline in the same pull
request:

```bash
python -m benchmarks.run --json /tmp/r.json   # then copy the new values into baseline.json
```

## Add a sample

Append a `Sample` to [corpus.py](corpus.py): a unique id (`mNN-…` malicious,
`bNN-…` benign), the technique, the files, and — for a known gap — a note
explaining it. New techniques that SkillAttest misses are especially welcome;
they are the roadmap.
