"""SkillAttest benchmark: how well does a scanner separate attacks from real skills?

Usage (from the repository root)::

    python -m benchmarks.run                                    # summary on screen
    python -m benchmarks.run --markdown benchmarks/RESULTS.md   # write the report
    python -m benchmarks.run --check benchmarks/baseline.json   # CI regression gate
    python -m benchmarks.run --external                         # + pinned first-party repos (network)
    python -m benchmarks.run --tool "other=other-scanner scan {path}"   # compare another tool
    python -m benchmarks.run --dataset path/to/MalSkillBench/Dataset/Skills  # a public labelled dataset

Two operating points are measured for every tool:

* **block** - the verdict a CI gate acts on (SkillAttest: grade F / scan fails);
* **flag**  - anything a reviewer is asked to look at (SkillAttest: a medium+
  finding). A ``--tool`` command is judged by its exit code: ``0`` = pass,
  ``1`` = block, ``3`` = flagged for review only, anything else = the tool
  failed on that sample (counted as an error, never as a block). Scanners
  that use other codes get a small adapter, see ``benchmarks/adapters/``.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from benchmarks.corpus import BENIGN, MALICIOUS, SAMPLES, Sample

HERE = Path(__file__).resolve().parent


# --- tools -----------------------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    blocked: bool
    flagged: bool
    seconds: float
    detail: str = ""


class SkillAttestTool:
    """SkillAttest itself, in-process, with the default policy."""

    def __init__(self) -> None:
        from skillattest import __version__

        self.name = f"SkillAttest {__version__}"

    def evaluate(self, path: Path) -> Verdict:
        from skillattest.formats.base import discover_skills
        from skillattest.pipeline import grade_units
        from skillattest.security import scan_units
        from skillattest.security.models import Severity

        started = time.perf_counter()
        units = discover_skills(path)
        report = scan_units(units)
        grade = grade_units(units, report, {})
        blocked = grade.grade == "F" or not report.passed
        review = sorted({f.rule_id for f in report.findings if f.severity >= Severity.MEDIUM})
        return Verdict(blocked, blocked or bool(review), time.perf_counter() - started, ",".join(review))


class CommandTool:
    """Any scanner with a CLI: ``{path}`` is replaced. Exit 0 = pass, 1 = block,
    3 = flag only, anything else = error (so a crash never counts as a catch)."""

    def __init__(self, spec: str) -> None:
        name, sep, template = spec.partition("=")
        if not sep or "{path}" not in template:
            raise SystemExit(f"--tool expects NAME=COMMAND containing {{path}}, got {spec!r}")
        self.name, self.template = name.strip(), template.strip()
        self.spec = spec

    def evaluate(self, path: Path) -> Verdict:
        argv = [part.replace("{path}", str(path)) for part in shlex.split(self.template)]
        started = time.perf_counter()
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=300, check=False)
            code = proc.returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            return Verdict(False, False, time.perf_counter() - started, f"error: {exc}")
        seconds = time.perf_counter() - started
        if code in (0, 1):
            return Verdict(code == 1, code == 1, seconds, f"exit {code}")
        if code == 3:
            return Verdict(False, True, seconds, "exit 3 (review)")
        return Verdict(False, False, seconds, f"error: exit {code}")


# --- corpora ---------------------------------------------------------------------


def materialize(sample: Sample, root: Path) -> Path:
    """Write ``sample`` to disk; the skill folder matches its frontmatter name."""
    name = sample.id
    manifest = sample.files.get("SKILL.md", "")
    for line in manifest.splitlines()[1:4]:
        if line.startswith("name:"):
            name = line.split(":", 1)[1].strip()
    target = root / sample.id / name
    for rel, text in sample.files.items():
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return target


def fetch_external(cache: Path) -> list[tuple[str, Path]]:
    """Shallow-fetch each pinned repository once into ``cache``."""
    spec = json.loads((HERE / "external.json").read_text(encoding="utf-8"))
    checkouts = []
    for entry in spec["repositories"]:
        repo, commit = entry["repo"], entry["commit"]
        dest = cache / f"{repo.replace('/', '__')}-{commit[:12]}"
        # Re-fetch unless the checkout is complete: an interrupted fetch leaves
        # a .git folder with no commit, which would silently drop every skill
        # in that repository from the results.
        if _checked_out_commit(dest) != commit:
            dest.mkdir(parents=True, exist_ok=True)
            for argv in (
                ["git", "init", "-q"],
                ["git", "fetch", "-q", "--depth", "1", f"https://github.com/{repo}.git", commit],
                ["git", "checkout", "-q", "--force", "FETCH_HEAD"],
            ):
                subprocess.run(argv, cwd=dest, check=True)
            if _checked_out_commit(dest) != commit:
                raise SystemExit(f"could not check out {repo}@{commit}")
        checkouts.append((repo, dest))
    return checkouts


def _checked_out_commit(dest: Path) -> str | None:
    if not (dest / ".git").is_dir():
        return None
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=dest, capture_output=True, text=True, check=False
    )
    return result.stdout.strip() if result.returncode == 0 else None


def external_targets(root: Path) -> list[Path]:
    """Every skill folder, plugin bundle and MCP config in a checkout."""
    targets = {p.parent for p in root.rglob("SKILL.md") if ".git" not in p.parts}
    targets |= {p.parent.parent for p in root.rglob("plugin.json") if p.parent.name == ".claude-plugin"}
    targets |= {p for p in root.rglob(".mcp.json") if ".git" not in p.parts}
    return sorted(targets)


# --- labelled datasets on disk ---------------------------------------------------

#: Folder names (case-insensitive) that label every skill below them.
DATASET_LABELS = {
    "malicious": MALICIOUS, "malware": MALICIOUS, "malicious_skills": MALICIOUS, "attack": MALICIOUS,
    "benign": BENIGN, "benign_skills": BENIGN, "clean": BENIGN, "legitimate": BENIGN,
}


def dataset_samples(root: Path, limit: int = 0) -> list[tuple[str, str, Path]]:
    """``(id, label, folder)`` for a dataset laid out as ``<label>/<skill>/...``.

    Works with public datasets such as MalSkillBench (``Skills/malware``,
    ``Skills/benign``) without copying them: samples are read in place and
    never executed. ``limit`` keeps an evenly spaced, deterministic subset
    of at most ``limit`` skills per label.
    """
    samples: list[tuple[str, str, Path]] = []
    for label_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        label = DATASET_LABELS.get(label_dir.name.lower())
        if label is None:
            continue
        skills = sorted(p for p in label_dir.iterdir() if p.is_dir())
        if limit and len(skills) > limit:
            step = len(skills) / limit
            skills = [skills[int(k * step)] for k in range(limit)]
        samples += [(f"{label_dir.name}/{p.name}", label, p) for p in skills]
    if not samples:
        raise SystemExit(
            f"--dataset {root}: no labelled folders found (expected subfolders such as "
            f"{', '.join(sorted(DATASET_LABELS))})"
        )
    return samples


def _evaluate_dataset_sample(args: tuple[str | None, str, str]) -> tuple[str, bool, bool, float, str]:
    """One sample with one tool: ``spec`` is None for SkillAttest, else a ``--tool`` spec."""
    spec, sample_id, path = args
    try:
        tool = SkillAttestTool() if spec is None else CommandTool(spec)
        v = tool.evaluate(Path(path))
    except Exception as exc:  # a malformed sample must not stop a long run
        return sample_id, False, False, 0.0, f"error: {type(exc).__name__}"
    return sample_id, v.blocked, v.flagged, v.seconds, v.detail


def dataset_metrics(samples, verdicts: dict[str, Verdict]) -> dict:
    """Same metrics as the built-in corpus, keyed like :func:`corpus_metrics`."""

    @dataclass(frozen=True)
    class _S:
        label: str

    return corpus_metrics([(_S(label), verdicts[sid]) for sid, label, _ in samples])


# --- metrics ---------------------------------------------------------------------


def _rate(part: int, whole: int) -> float:
    return round(part / whole, 4) if whole else 0.0


def corpus_metrics(rows: list[tuple[Sample, Verdict]]) -> dict:
    mal = [v for s, v in rows if s.label == MALICIOUS]
    ben = [v for s, v in rows if s.label == BENIGN]
    tp, fp = sum(v.blocked for v in mal), sum(v.blocked for v in ben)
    precision = _rate(tp, tp + fp)
    recall = _rate(tp, len(mal))
    return {
        "malicious": len(mal),
        "benign": len(ben),
        "blocked_malicious": tp,
        "flagged_malicious": sum(v.flagged for v in mal),
        "blocked_benign": fp,
        "flagged_benign": sum(v.flagged for v in ben),
        "recall_block": recall,
        "recall_flag": _rate(sum(v.flagged for v in mal), len(mal)),
        "false_block_rate": _rate(fp, len(ben)),
        "false_flag_rate": _rate(sum(v.flagged for v in ben), len(ben)),
        "precision_block": precision,
        "f1_block": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "seconds": round(sum(v.seconds for _, v in rows), 2),
        "not_scanned": sum(_failed(v) for _, v in rows),
    }


def check_baseline(metrics: dict, baseline: dict) -> list[str]:
    """Regressions against the committed baseline (empty list = OK)."""
    failures = []
    for key, limit in baseline.items():
        if key.startswith("min_") and metrics[key[4:]] < limit:
            failures.append(f"{key[4:]} fell to {metrics[key[4:]]} (baseline minimum {limit})")
        if key.startswith("max_") and metrics[key[4:]] > limit:
            failures.append(f"{key[4:]} rose to {metrics[key[4:]]} (baseline maximum {limit})")
    return failures


# --- report ----------------------------------------------------------------------


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _failed(v: Verdict) -> bool:
    return v.detail.startswith("error")


def _mark(v: Verdict) -> str:
    if _failed(v):
        return "not scanned"
    return "BLOCK" if v.blocked else ("flag" if v.flagged else "pass")


def _not_scanned_note(stats: dict, key: str = "not_scanned") -> list[str]:
    parts = [f"{name}: {m[key]}" for name, m in stats.items() if m.get(key)]
    if not parts:
        return []
    return ["", "Samples a tool could not scan count as neither blocked nor flagged, which lowers "
            f"its catch rate and its false-alarm rate. Not scanned: {', '.join(parts)}."]


def render_markdown(tools, corpus_rows, corpus_stats, external_stats, dataset_stats=None) -> str:
    names = [t.name for t in tools]
    first = corpus_stats[names[0]]
    lines = [
        "# SkillAttest benchmark results",
        "",
        f"Generated {datetime.now(timezone.utc):%Y-%m-%d} by `python -m benchmarks.run --markdown "
        "benchmarks/RESULTS.md`. Corpus: "
        f"{first['malicious']} malicious and {first['benign']} benign skills "
        "([corpus.py](corpus.py), methodology in [README.md](README.md)).",
        "",
        "The corpus was written by the SkillAttest authors, who also wrote the rules, so its "
        "numbers flatter SkillAttest: treat them as a regression test. Independent datasets "
        "(`--dataset`) are the fairer measure.",
        "",
        "**Block** = the tool fails the skill (a CI gate stops it). **Flag** = the tool at least asks a human to review it.",
        "",
        "## Labelled corpus",
        "",
        "| Tool | Attacks blocked | Attacks flagged | Benign wrongly blocked | Benign flagged | Precision (block) | F1 (block) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name in names:
        m = corpus_stats[name]
        lines.append(
            f"| {name} | {m['blocked_malicious']}/{m['malicious']} ({_pct(m['recall_block'])}) "
            f"| {m['flagged_malicious']}/{m['malicious']} ({_pct(m['recall_flag'])}) "
            f"| {m['blocked_benign']}/{m['benign']} ({_pct(m['false_block_rate'])}) "
            f"| {m['flagged_benign']}/{m['benign']} ({_pct(m['false_flag_rate'])}) "
            f"| {_pct(m['precision_block'])} | {m['f1_block']:.2f} |"
        )
    lines += _not_scanned_note(corpus_stats)
    if external_stats:
        lines += [
            "",
            "## First-party skills (pinned repositories in [external.json](external.json))",
            "",
            "Every unit here is assumed benign, so every block is a false alarm.",
            "",
            "| Tool | Units | Wrongly blocked | Flagged for review |",
            "| --- | --- | --- | --- |",
        ]
        for name in names:
            e = external_stats[name]
            lines.append(
                f"| {name} | {e['units']} | {e['blocked']} ({_pct(e['false_block_rate'])}) "
                f"| {e['flagged']} ({_pct(e['false_flag_rate'])}) |"
            )
        lines += _not_scanned_note(external_stats)
    if dataset_stats:
        d = dataset_stats
        subset = f", an evenly spaced subset of at most {d['limit']} per label" if d.get("limit") else ""
        lines += [
            "",
            f"## Public dataset: {d['name']}",
            "",
            f"{d['malicious']} malicious and {d['benign']} benign skills{subset}, read in place (never run). "
            "Labels are the dataset authors'.",
            "",
            "| Tool | Attacks blocked | Attacks flagged | Benign wrongly blocked | Benign flagged | Precision (block) | F1 (block) |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for tool_name, t in (d.get("tools") or {d["tool"]: d}).items():
            lines.append(
                f"| {tool_name} | {t['blocked_malicious']}/{t['malicious']} ({_pct(t['recall_block'])}) "
                f"| {t['flagged_malicious']}/{t['malicious']} ({_pct(t['recall_flag'])}) "
                f"| {t['blocked_benign']}/{t['benign']} ({_pct(t['false_block_rate'])}) "
                f"| {t['flagged_benign']}/{t['benign']} ({_pct(t['false_flag_rate'])}) "
                f"| {_pct(t['precision_block'])} | {t['f1_block']:.2f} |"
            )
        if len(d.get("tools") or {}) > 1:
            errors = ", ".join(f"{n}: {t['errors']}" for n, t in d["tools"].items())
            lines += ["", f"Samples a tool failed to scan count as neither blocked nor flagged ({errors})."]
    lines += ["", "## Every sample", "", "| Sample | Label | Technique | " + " | ".join(names) + " |",
              "| --- | --- | --- | " + " | ".join("---" for _ in names) + " |"]
    for sample, verdicts in corpus_rows:
        cells = " | ".join(_mark(verdicts[n]) for n in names)
        lines.append(f"| `{sample.id}` | {sample.label} | {sample.technique} | {cells} |")
    gaps = [
        (s, verdicts[names[0]])
        for s, verdicts in corpus_rows
        if (s.label == MALICIOUS) != verdicts[names[0]].blocked
    ]
    lines += ["", f"## Known gaps ({names[0]})", ""]
    if not gaps:
        lines.append("None in this corpus.")
    for s, v in gaps:
        kind = "missed attack" if s.label == MALICIOUS else "false block"
        why = s.note or (f"rules: {v.detail}" if v.detail else "no finding")
        lines.append(f"- **{s.id}** ({kind}, {_mark(v)}): {why}")
    return "\n".join(lines) + "\n"


# --- main ------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.run", description=__doc__.split("\n\n")[0])
    parser.add_argument("--tool", action="append", default=[], metavar="NAME=COMMAND",
                        help="also benchmark another scanner; {path} is replaced; exit 0 pass, 1 block, "
                             "3 flag only, anything else = could not scan")
    parser.add_argument("--external", action="store_true", help="include pinned first-party repositories (network)")
    parser.add_argument("--cache", default=".benchmark-cache", help="where --external checkouts are kept")
    parser.add_argument("--markdown", metavar="PATH", help="write the markdown report here")
    parser.add_argument("--json", metavar="PATH", help="write machine-readable results here")
    parser.add_argument("--check", metavar="BASELINE", help="exit 1 if SkillAttest regresses below the baseline")
    parser.add_argument("--dataset", metavar="DIR",
                        help="also score a labelled dataset laid out as <malicious|malware|benign>/<skill>/ "
                             "(for example MalSkillBench's Dataset/Skills); samples are read, never run")
    parser.add_argument("--dataset-name", metavar="NAME", help="name shown for --dataset (default: folder name)")
    parser.add_argument("--dataset-limit", type=int, default=0, metavar="N",
                        help="score an evenly spaced subset of at most N skills per label")
    parser.add_argument("--jobs", type=int, default=1, metavar="N", help="worker processes for --dataset")
    args = parser.parse_args(argv)

    tools = [SkillAttestTool(), *(CommandTool(spec) for spec in args.tool)]
    corpus_rows: list[tuple[Sample, dict[str, Verdict]]] = []
    with tempfile.TemporaryDirectory(prefix="skillattest-bench-") as tmp:
        for sample in SAMPLES:
            path = materialize(sample, Path(tmp))
            corpus_rows.append((sample, {t.name: t.evaluate(path) for t in tools}))
    corpus_stats = {t.name: corpus_metrics([(s, v[t.name]) for s, v in corpus_rows]) for t in tools}

    external_stats = {}
    if args.external:
        targets = [t for _, checkout in fetch_external(Path(args.cache)) for t in external_targets(checkout)]
        for tool in tools:
            verdicts = [tool.evaluate(t) for t in targets]
            blocked, flagged = sum(v.blocked for v in verdicts), sum(v.flagged for v in verdicts)
            external_stats[tool.name] = {
                "units": len(verdicts), "blocked": blocked, "flagged": flagged,
                "false_block_rate": _rate(blocked, len(verdicts)), "false_flag_rate": _rate(flagged, len(verdicts)),
                "seconds": round(sum(v.seconds for v in verdicts), 2),
                "not_scanned": sum(_failed(v) for v in verdicts),
            }

    dataset_stats = {}
    if args.dataset:
        root = Path(args.dataset)
        samples = dataset_samples(root, args.dataset_limit)
        name = args.dataset_name or root.name
        per_tool: dict[str, dict] = {}
        primary_verdicts: dict[str, Verdict] = {}
        for tool in tools:
            spec = getattr(tool, "spec", None)
            work = [(spec, sid, str(path)) for sid, _, path in samples]
            if args.jobs > 1:
                from concurrent.futures import ProcessPoolExecutor

                with ProcessPoolExecutor(max_workers=args.jobs) as pool:
                    results = list(pool.map(_evaluate_dataset_sample, work, chunksize=8))
            else:
                results = [_evaluate_dataset_sample(item) for item in work]
            verdicts = {sid: Verdict(b, f, sec, d) for sid, b, f, sec, d in results}
            if not primary_verdicts:
                primary_verdicts = verdicts
            per_tool[tool.name] = {
                "errors": sum(1 for *_, d in results if d.startswith("error:")),
                **dataset_metrics(samples, verdicts),
            }
            m = per_tool[tool.name]
            print(
                f"{tool.name} on {name}: blocks {m['blocked_malicious']}/{m['malicious']} attacks "
                f"({_pct(m['recall_block'])}), flags {_pct(m['recall_flag'])}; wrongly blocks "
                f"{m['blocked_benign']}/{m['benign']} benign ({_pct(m['false_block_rate'])}); "
                f"precision {_pct(m['precision_block'])}, F1 {m['f1_block']:.2f}; errors {m['errors']}"
            )
        dataset_stats = {
            "name": name,
            "tool": tools[0].name,
            "limit": args.dataset_limit,
            **per_tool[tools[0].name],
            "tools": per_tool,
        }
        v = primary_verdicts
        dataset_stats["missed"] = [sid for sid, label, _ in samples if label == MALICIOUS and not v[sid].blocked]
        dataset_stats["false_blocks"] = [sid for sid, label, _ in samples if label == BENIGN and v[sid].blocked]

    for tool in tools:
        m = corpus_stats[tool.name]
        print(
            f"{tool.name}: blocks {m['blocked_malicious']}/{m['malicious']} attacks "
            f"({_pct(m['recall_block'])}), flags {_pct(m['recall_flag'])}; wrongly blocks "
            f"{m['blocked_benign']}/{m['benign']} benign ({_pct(m['false_block_rate'])}); {m['seconds']}s"
        )
        if tool.name in external_stats:
            e = external_stats[tool.name]
            print(f"  first-party repos: {e['blocked']}/{e['units']} wrongly blocked ({_pct(e['false_block_rate'])})")

    if args.markdown:
        Path(args.markdown).write_text(
            render_markdown(tools, corpus_rows, corpus_stats, external_stats, dataset_stats), encoding="utf-8"
        )
    if args.json:
        payload = {
            "corpus": corpus_stats,
            "external": external_stats,
            "dataset": dataset_stats,
            "samples": [
                {"id": s.id, "label": s.label, "technique": s.technique,
                 **{name: {"blocked": v.blocked, "flagged": v.flagged, "detail": v.detail} for name, v in vs.items()}}
                for s, vs in corpus_rows
            ],
        }
        Path(args.json).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if args.check:
        failures = check_baseline(corpus_stats[tools[0].name], json.loads(Path(args.check).read_text(encoding="utf-8")))
        for failure in failures:
            print(f"REGRESSION: {failure}", file=sys.stderr)
        return 1 if failures else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
