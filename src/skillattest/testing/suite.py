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
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import SuiteError
from ..fsutil import relative_path_problem
from ..yamlite import YAMLiteError
from ..yamlite import loads as yamlite_loads

__all__ = [
    "PLACEHOLDER_MARKER",
    "Expectation",
    "FileExpect",
    "JudgeExpect",
    "StreamExpect",
    "TestCase",
    "TestSuite",
    "case_checks_content",
    "case_exercises_skill",
    "find_suite",
    "is_placeholder_suite",
    "load_suite",
]

#: Marker comment written by ``skillattest init``. A suite that still
#: contains it (or that matches the pre-0.2.2 template verbatim) is an
#: untouched placeholder and earns no grading credit.
PLACEHOLDER_MARKER = "# skillattest-placeholder: replace with real checks"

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


def _validate_suite_path(name: str, where: str) -> str:
    """Suite paths must be relative and confined to the sandbox.

    Absolute paths, ``~``, Windows drive letters and ``..`` components
    are rejected: a suite is authored by the skill and must never be able
    to touch or read files outside its sandbox copy.
    """
    problem = relative_path_problem(name)
    if problem is not None:
        raise SuiteError(f"{where}: {problem}")
    return str(name)


def _validate_regexes(patterns: tuple[str, ...], where: str) -> None:
    """Compile every ``matches`` pattern now so bad regexes fail cleanly."""
    for pattern in patterns:
        try:
            re.compile(pattern, re.MULTILINE)
        except re.error as exc:
            raise SuiteError(f"{where}: invalid regex /{pattern}/: {exc}") from None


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
        expect = StreamExpect(
            contains=tuple(_as_list(data.get("contains"))),
            not_contains=tuple(_as_list(data.get("not_contains"))),
            matches=tuple(_as_list(data.get("matches"))),
        )
        _validate_regexes(expect.matches, where)
        return expect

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
        if isinstance(data, dict):
            expect = FileExpect(
                exists=bool(data.get("exists", True)),
                contains=tuple(_as_list(data.get("contains"))),
                not_contains=tuple(_as_list(data.get("not_contains"))),
                matches=tuple(_as_list(data.get("matches"))),
            )
            _validate_regexes(expect.matches, where)
            return expect
        raise SuiteError(f"{where}: expected a mapping, string or bool")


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
            _validate_suite_path(str(name), f"{where}.files")
            files[str(name)] = FileExpect.from_mapping(spec, f"{where}.files[{name}]")
        judge_raw = data.get("judge")
        judge = JudgeExpect.from_mapping(judge_raw, f"{where}.judge") if judge_raw else None
        expect = Expectation(
            exit_code=exit_code,
            stdout=StreamExpect.from_mapping(data.get("stdout"), f"{where}.stdout"),
            stderr=StreamExpect.from_mapping(data.get("stderr"), f"{where}.stderr"),
            files=files,
            judge=judge,
        )
        # A case that asserts nothing must not be able to "pass" by
        # default: exit_code null with no stream/file/judge assertion is
        # an authoring error. (No 'expect' at all defaults to exit_code 0,
        # which is a real assertion.)
        if (
            exit_code is None
            and expect.stdout.is_empty
            and expect.stderr.is_empty
            and not expect.files
            and expect.judge is None
        ):
            raise SuiteError(
                f"{where}: case asserts nothing - set 'exit_code', a stream/file "
                "expectation, or a judge criterion"
            )
        return expect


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
            files={
                _validate_suite_path(k, f"{where}: 'files'"): v
                for k, v in _as_str_map(data.get("files"), f"{where}: 'files'").items()
            },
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


#: Signatures of the ``skillattest init`` template that must not earn
#: grading credit until the author replaces them with real checks.
_PLACEHOLDER_SIGNATURES = (
    "smoke test - replace with a real check",
    'echo "replace this with a real command from your skill"',
)


def is_placeholder_suite(suite_path: str | os.PathLike[str]) -> bool:
    """True when the suite is an untouched ``skillattest init`` scaffold."""
    path = Path(suite_path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return False
    if PLACEHOLDER_MARKER in text:
        return True
    return all(sig in text for sig in _PLACEHOLDER_SIGNATURES)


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
    if not cases_raw:
        raise SuiteError(
            f"{suite_path.name}: suite defines no cases - add at least one case "
            "(or delete the file; a skill without a suite is graded as untested)"
        )
    cases = tuple(TestCase.from_mapping(c, i, suite_path) for i, c in enumerate(cases_raw))

    return TestSuite(
        name=str(data.get("suite", suite_path.parent.name)),
        description=str(data.get("description", "")),
        path=suite_path,
        skill_dir=suite_path.parent if suite_path.parent.name != "tests" else suite_path.parent.parent,
        cases=cases,
    )


# --- how much a case proves (used by the grade A minimum) --------------------

#: Files whose execution proves the skill works: code, and anything kept in a
#: conventional script folder. Docs, the manifest and the suite itself are
#: not the skill's behaviour.
_CODE_EXTS = frozenset({
    ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".sh", ".bash", ".zsh", ".rb", ".pl",
    ".php", ".ps1", ".lua", ".r", ".jl", ".go", ".rs", ".java", ".kt", ".swift", ".exs", ".ex",
})
_SCRIPT_DIRS = ("scripts/", "bin/", "tools/", "src/", "lib/")
#: Commands that only *look at* a file. ``cat scripts/run.py`` proves the
#: file exists, not that the skill works.
_VIEWERS = frozenset({
    "cat", "head", "tail", "less", "more", "wc", "grep", "egrep", "fgrep", "rg", "ls", "stat",
    "file", "test", "[", "[[", "diff", "cmp", "md5sum", "sha256sum", "shasum", "du", "find", "echo", "printf",
})
_WRAPPERS = frozenset({"sudo", "env", "time", "nice", "timeout", "exec", "command"})
_SEGMENT_SPLIT_RE = re.compile(r"\|\||&&|[|;\n]|\$\(|`|\(")


def _skill_code_files(skill_files) -> set[str]:
    code = set()
    for raw in skill_files:
        rel = str(raw).replace("\\", "/")
        name = rel.rsplit("/", 1)[-1]
        if name in SUITE_LOCATIONS or rel in SUITE_LOCATIONS or name == "SKILL.md":
            continue
        ext = os.path.splitext(name)[1].lower()
        if ext in _CODE_EXTS or (rel.startswith(_SCRIPT_DIRS) and ext not in {".md", ".txt", ".json", ".yaml", ".yml"}):
            code.add(rel)
    return code


def _command_word(segment: str) -> str:
    for raw in segment.split():
        word = raw.strip("\"'")
        if not word or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word) or word in _WRAPPERS:
            continue
        if word.startswith("-") and len(word) > 1:
            continue
        return word.rsplit("/", 1)[-1]
    return ""


def case_exercises_skill(case: TestCase, skill_files) -> bool:
    """True when the case *runs* one of the skill's own code files.

    The file must appear in the ``run`` command (by path, or by file name
    for files with an extension) in a command segment that is not a mere
    viewer such as ``cat`` or ``grep``.
    """
    code = _skill_code_files(skill_files)
    if not code:
        return False
    names = {rel.rsplit("/", 1)[-1] for rel in code}
    for segment in _SEGMENT_SPLIT_RE.split(case.run):
        if _command_word(segment) in _VIEWERS:
            continue
        for raw in re.findall(r"[\w./-]+", segment):
            path = raw.removeprefix("./")
            if path in code or path.rsplit("/", 1)[-1] in names:
                return True
    return False


def case_checks_content(case: TestCase) -> bool:
    """True when the case checks *what* the skill produced, not only that it
    exited: expected text or a pattern in stdout, stderr or a file, or a
    judge criterion. ``not_contains`` alone and bare file existence do not
    count."""
    expect = case.expect
    if expect.judge is not None:
        return True
    if any(s.strip() for s in (*expect.stdout.contains, *expect.stderr.contains)):
        return True
    if any(p.strip(".*^$ ") for p in (*expect.stdout.matches, *expect.stderr.matches)):
        return True
    return any(
        any(c.strip() for c in f.contains) or any(p.strip(".*^$ ") for p in f.matches)
        for f in expect.files.values()
    )
