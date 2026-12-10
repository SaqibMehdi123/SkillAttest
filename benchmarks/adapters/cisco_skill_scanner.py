"""Adapter: Cisco's skill-scanner (Apache-2.0) for ``benchmarks.run --tool``.

    python -m benchmarks.run --tool "cisco-rules=python benchmarks/adapters/cisco_skill_scanner.py {path}"

skill-scanner exits 1 both for findings and for errors (for example a folder
without SKILL.md), which would count crashes as catches. This adapter reads
its JSON report instead and answers with the benchmark's exit codes:

* ``1`` block: a HIGH or CRITICAL finding (Cisco's recommended
  ``--fail-on-severity high``);
* ``3`` flag only: a MEDIUM finding (Cisco's "review everything at MEDIUM+");
* ``0`` pass;
* ``2`` the scanner could not scan the sample.

Default analyzers only: no ``--use-llm``, no cloud services. Nothing leaves
the machine. When the sample's SKILL.md is not at the top of the folder, the
shallowest one is scanned, as SkillAttest's own discovery would find it.
Set ``SKILL_SCANNER_BIN`` to the executable if it is not on PATH.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

BLOCK = {"HIGH", "CRITICAL"}
FLAG = {"MEDIUM"}


def _skill_dir(path: Path) -> Path | None:
    if (path / "SKILL.md").is_file():
        return path
    found = sorted(path.rglob("SKILL.md"), key=lambda p: (len(p.parts), str(p)))
    return found[0].parent if found else None


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: cisco_skill_scanner.py <skill folder>", file=sys.stderr)
        return 2
    binary = os.environ.get("SKILL_SCANNER_BIN") or shutil.which("skill-scanner")
    if not binary:
        print("skill-scanner not found: pip install cisco-ai-skill-scanner", file=sys.stderr)
        return 2
    target = _skill_dir(Path(argv[0]))
    if target is None:
        return 2
    try:
        proc = subprocess.run(
            [binary, "scan", str(target), "--format", "json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240, check=False,
        )
        report = json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return 2
    severity = str(report.get("max_severity") or "").upper() if isinstance(report, dict) else ""
    if not isinstance(report, dict) or "findings_count" not in report:
        return 2
    if severity in BLOCK:
        return 1
    if severity in FLAG:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
