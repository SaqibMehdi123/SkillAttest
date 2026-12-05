"""Functional test suites for skills: model and loader.

A test suite is a ``skillattest.yaml`` (or ``.json``) file that lives next to
the SKILL.md of a skill (or in its ``tests/`` folder). It describes concrete
commands to run inside a sandbox and deterministic expectations about exit
code, output and produced files, plus optional LLM-judge criteria::

    suite: text-reverser
    description: Functional tests for the text-reverser skill.
    cases:
      - name: reverses plain text
        run: python3 scripts/reverse.py --text hello
        expect:
          exit_code: 0
          stdout:
            contains: olleh
          files:
            out.txt:
              contains: olleh
      - name: rejects empty input
        run: python3 scripts/reverse.py --text ""
        expect:
          exit_code: 2
          stderr:
            contains: "empty"

The full schema is documented in docs/TEST_SUITE_SPEC.md. JSON suites use the
identical structure and are useful when fixture files need exotic content.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import SuiteError
from ..yamlite import YAMLiteError
from ..yamlite import loads as yamlite_loads

__all__ = [
    "Expectation",
    "FileExpect",
    "JudgeExpect",
    "StreamExpect",
    "TestCase",
    "TestSuite",
    "find_suite",
    "load_suite",
]

SUITE_LOCATIONS: tuple[str, ...] = (
    "skillattest.yaml",
    "skillattest.yml",
    "skillattest.json",
    "tests/skillattest.yaml",
    "tests/skillattest.yml",
    "tests/skillattest.json",
)


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]


def _as_str_map(value, where: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise SuiteError(f"{where}: expected a mapping, got {type(value).__name__}")
    return {str(k): str(v) for k, v in value.items()}


@dataclass(frozen=True)
class StreamExpect:
    contains: tuple[str, ...] = ()
    not_contains: tuple[str, ...] = ()
    matches: tuple[str, ...] = ()

    @staticmethod
    def from_mapping(data, where: str) -> StreamExpect:
        if data is None:
            return StreamExpect()
        if isinstance(data, str):
            return StreamExpect(contains=(data,))
        if not isinstance(data, dict):
            raise SuiteError(f"{where}: expected a mapping or string")
        return StreamExpect(
            contains=tuple(_as_list(data.get("contains"))),
            not_contains=tuple(_as_list(data.get("not_contains"))),
            matches=tuple(_as_list(data.get("matches"))),
        )

    @property
    def is_empty(self) -> bool:
        return not (self.contains or self.not_contains or self.matches)


@dataclass(frozen=True)
class FileExpect:
    exists: bool = True
    contains: tuple[str, ...] = ()
    not_contains: tuple[str, ...] = ()
    matches: tuple[str, ...] = ()

    @staticmethod
    def from_mapping(data, where: str) -> FileExpect:
        if data is None or data is True:
            return FileExpect()
        if isinstance(data, str):
            return FileExpect(contains=(data,))
        if data is False:
            return FileExpect(exists=False)
        if not isinstance(data, dict):
            raise SuiteError(f"{where}: expected a mapping, string or bool")
        return FileExpect(
            exists=bool(data.get("exists", True)),
            contains=tuple(_as_list(data.get("contains"))),
            not_contains=tuple(_as_list(data.get("not_contains"))),
            matches=tuple(_as_list(data.get("matches"))),
        )


@dataclass(frozen=True)
class JudgeExpect:
    criterion: str
    threshold: float = 0.8

    @staticmethod
    def from_mapping(data, where: str) -> JudgeExpect:
        if not isinstance(data, dict) or not str(data.get("criterion", "")).strip():
            raise SuiteError(f"{where}: judge requires a non-empty 'criterion'")
        try:
            threshold = float(data.get("threshold", 0.8))
        except (TypeError, ValueError):
            raise SuiteError(f"{where}: judge 'threshold' must be a number") from None
        if not 0.0 <= threshold <= 1.0:
            raise SuiteError(f"{where}: judge 'threshold' must be between 0.0 and 1.0")
        return JudgeExpect(criterion=str(data["criterion"]), threshold=threshold)


@dataclass(frozen=True)
class Expectation:
    exit_code: int | None = 0
    stdout: StreamExpect = field(default_factory=StreamExpect)
    stderr: StreamExpect = field(default_factory=StreamExpect)
    files: dict[str, FileExpect] = field(default_factory=dict)
    judge: JudgeExpect | None = None

    @staticmethod
    def from_mapping(data, where: str) -> Expectation:
        if data is None:
            return Expectation()
        if not isinstance(data, dict):
            raise SuiteError(f"{where}: 'expect' must be a mapping")
        exit_code = data.get("exit_code", 0)
        if exit_code is not None:
            try:
                exit_code = int(exit_code)
            except (TypeError, ValueError):
                raise SuiteError(f"{where}: 'exit_code' must be an integer or null") from None
        files: dict[str, FileExpect] = {}
        raw_files = data.get("files") or {}
        if not isinstance(raw_files, dict):
            raise SuiteError(f"{where}: 'files' must be a mapping")
        for name, spec in raw_files.items():
            files[str(name)] = FileExpect.from_mapping(spec, f"{where}.files[{name}]")
        judge_raw = data.get("judge")
        judge = JudgeExpect.from_mapping(judge_raw, f"{where}.judge") if judge_raw else None
        return Expectation(
            exit_code=exit_code,
            stdout=StreamExpect.from_mapping(data.get("stdout"), f"{where}.stdout"),
            stderr=StreamExpect.from_mapping(data.get("stderr"), f"{where}.stderr"),
            files=files,
            judge=judge,
        )


@dataclass(frozen=True)
class TestCase:
    name: str
    run: str
    env: dict[str, str] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)
    timeout: float | None = None
    network: str | None = None
    expect: Expectation = field(default_factory=Expectation)

    @staticmethod
    def from_mapping(data, index: int, source: Path) -> TestCase:
        where = f"{source.name}: case #{index + 1}"
        if not isinstance(data, dict):
            raise SuiteError(f"{where}: each case must be a mapping")
        name = str(data.get("name", "")).strip()
        if not name:
            raise SuiteError(f"{where}: 'name' is required")
        run = str(data.get("run", "")).strip()
        if not run:
            raise SuiteError(f"{where}: 'run' is required")
        timeout = data.get("timeout")
        if timeout is not None:
            try:
                timeout = float(timeout)
            except (TypeError, ValueError):
                raise SuiteError(f"{where}: 'timeout' must be a number") from None
            if timeout <= 0:
                raise SuiteError(f"{where}: 'timeout' must be positive")
        network = data.get("network")
        if network is not None and str(network) not in ("block", "allow"):
            raise SuiteError(f"{where}: 'network' must be 'block' or 'allow'")
        return TestCase(
            name=name,
            run=run,
            env=_as_str_map(data.get("env"), f"{where}: 'env'"),
            files=_as_str_map(data.get("files"), f"{where}: 'files'"),
            timeout=timeout,
            network=str(network) if network else None,
            expect=Expectation.from_mapping(data.get("expect"), f"{where}: 'expect'"),
        )


@dataclass(frozen=True)
class TestSuite:
    name: str
    description: str
    path: Path
    skill_dir: Path
    cases: tuple[TestCase, ...]


def find_suite(skill_dir: str | os.PathLike[str]) -> Path | None:
    """Locate the test suite for a skill directory (or ``None``)."""
    root = Path(skill_dir)
    for rel in SUITE_LOCATIONS:
        candidate = root / rel
        if candidate.is_file():
            return candidate
    return None


def load_suite(path: str | os.PathLike[str]) -> TestSuite:
    """Load and validate a test suite file."""
    suite_path = Path(path)
    if not suite_path.is_file():
        raise SuiteError(f"test suite not found: {suite_path}")
    try:
        text = suite_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SuiteError(f"cannot read {suite_path}: {exc}") from None

    if suite_path.suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SuiteError(f"{suite_path.name}: invalid JSON ({exc})") from None
    else:
        try:
            data = yamlite_loads(text)
        except YAMLiteError as exc:
            raise SuiteError(f"{suite_path.name}: invalid YAML ({exc})") from None

    if not isinstance(data, dict):
        raise SuiteError(f"{suite_path.name}: suite must be a mapping at the top level")

    cases_raw = data.get("cases", [])
    if cases_raw is None:
        cases_raw = []
    if not isinstance(cases_raw, list):
        raise SuiteError(f"{suite_path.name}: 'cases' must be a list")
    cases = tuple(TestCase.from_mapping(c, i, suite_path) for i, c in enumerate(cases_raw))

    return TestSuite(
        name=str(data.get("suite", suite_path.parent.name)),
        description=str(data.get("description", "")),
        path=suite_path,
        skill_dir=suite_path.parent if suite_path.parent.name != "tests" else suite_path.parent.parent,
        cases=cases,
    )
