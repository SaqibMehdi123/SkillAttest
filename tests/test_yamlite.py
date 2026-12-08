"""Unit tests for the dependency-free YAML-subset parser (yamlite)."""

from __future__ import annotations

import pytest

from skillattest.yamlite import YAMLiteError, loads


class TestScalars:
    def test_int_float_bool_null(self):
        doc = "count: 3\nratio: 2.5\nenabled: true\ndisabled: false\nmissing: null\nabsent: ~\n"
        data = loads(doc)
        assert data["count"] == 3
        assert data["ratio"] == 2.5
        assert data["enabled"] is True
        assert data["disabled"] is False
        assert data["missing"] is None
        assert data["absent"] is None

    def test_yes_no_on_off_booleans(self):
        data = loads("a: yes\nb: no\nc: on\nd: off\n")
        assert data == {"a": True, "b": False, "c": True, "d": False}

    def test_quoted_strings_preserved(self):
        data = loads('name: "hello world"\npath: \'/tmp/x\'\n')
        assert data["name"] == "hello world"
        assert data["path"] == "/tmp/x"

    def test_plain_string_with_spaces(self):
        data = loads("description: reverses text strings deterministically\n")
        assert data["description"] == "reverses text strings deterministically"

    def test_inline_comments_stripped(self):
        data = loads("timeout: 30  # seconds\nname: x # trailing\n")
        assert data["timeout"] == 30
        assert data["name"] == "x"

    def test_hash_inside_quotes_is_not_a_comment(self):
        data = loads('value: "a # b"\n')
        assert data["value"] == "a # b"

    def test_full_line_comment_ignored(self):
        data = loads("# heading\nkey: value\n\n# trailing\n")
        assert data == {"key": "value"}

    def test_empty_document_returns_none(self):
        assert loads("") is None
        assert loads("# only a comment\n\n") is None

    def test_document_markers(self):
        data = loads("---\nkey: value\n...\n")
        assert data == {"key": "value"}


class TestFlowValues:
    def test_inline_json_list(self):
        data = loads("tags: [a, b, 3]\n")
        assert data["tags"] == ["a", "b", 3]

    def test_inline_json_mapping(self):
        data = loads('meta: {"x": 1, "y": "z"}\n')
        assert data["meta"] == {"x": 1, "y": "z"}

    def test_single_quoted_flow_upgraded(self):
        data = loads("meta: {'x': 'y'}\n")
        assert data["meta"] == {"x": "y"}


class TestNestedStructures:
    def test_nested_mapping_by_indent(self):
        doc = "outer:\n  inner: 1\n  deeper:\n    leaf: yes\n"
        data = loads(doc)
        assert data == {"outer": {"inner": 1, "deeper": {"leaf": True}}}

    def test_list_of_scalars(self):
        data = loads("items:\n  - one\n  - two\n  - 3\n")
        assert data["items"] == ["one", "two", 3]

    def test_list_of_mappings_dash_key_style(self):
        doc = (
            "cases:\n"
            "  - name: first\n"
            "    run: echo hi\n"
            "  - name: second\n"
            "    run: echo bye\n"
        )
        data = loads(doc)
        assert data["cases"] == [
            {"name": "first", "run": "echo hi"},
            {"name": "second", "run": "echo bye"},
        ]

    def test_nested_mapping_inside_list(self):
        doc = "steps:\n  -\n    name: alpha\n    cmd: ls\n"
        data = loads(doc)
        assert data["steps"] == [{"name": "alpha", "cmd": "ls"}]

    def test_block_scalar_keep(self):
        doc = "text: |\n  line one\n  line two\nnext: after\n"
        data = loads(doc)
        assert data["text"] == "line one\nline two\n"
        assert data["next"] == "after"

    def test_block_scalar_strip(self):
        doc = "text: |-\n  line one\n  line two\nnext: after\n"
        data = loads(doc)
        assert data["text"] == "line one\nline two"

    def test_block_scalar_preserves_relative_indent(self):
        doc = "code: |\n    def f():\n        return 1\n"
        data = loads(doc)
        assert data["code"] == "def f():\n    return 1\n"

    def test_key_with_number_prefix(self):
        data = loads("200-ok: yes\n")
        assert data["200-ok"] is True


class TestErrorsAndEdgeCases:
    def test_unexpected_indent_raises(self):
        with pytest.raises(YAMLiteError):
            loads("a: 1\n    b: 2\n")

    def test_non_key_line_raises(self):
        with pytest.raises(YAMLiteError):
            loads("just some text\n")

    def test_top_level_list(self):
        data = loads("- a\n- b\n")
        assert data == ["a", "b"]

    def test_empty_value_is_null(self):
        data = loads("key:\nother: 1\n")
        assert data["key"] is None
        assert data["other"] == 1

    def test_real_world_suite_document(self):
        """The exact shape of a skillattest.yaml suite parses losslessly."""
        doc = """\
suite: text-reverser
description: Functional tests for the reverser.

cases:
  - name: reverses plain text
    run: python3 scripts/reverse.py --text hello
    env:
      LOCALE: C
    expect:
      exit_code: 0
      stdout:
        contains: olleh
      files:
        out.txt:
          contains: result
"""
        data = loads(doc)
        assert data["suite"] == "text-reverser"
        case = data["cases"][0]
        assert case["name"] == "reverses plain text"
        assert case["run"].startswith("python3")
        assert case["env"] == {"LOCALE": "C"}
        assert case["expect"]["exit_code"] == 0
        assert case["expect"]["stdout"]["contains"] == "olleh"
        assert case["expect"]["files"]["out.txt"]["contains"] == "result"


class TestUnclosedFlow:
    def test_regex_starting_with_bracket_stays_text(self):
        assert loads("pattern: [a-z]+\n") == {"pattern": "[a-z]+"}

    def test_unclosed_list_is_not_silently_truncated(self):
        assert loads("files: [unclosed\n") == {"files": "[unclosed"}

    def test_closed_flow_still_parses(self):
        assert loads("files: [a, b]\n") == {"files": ["a", "b"]}


def test_package_never_imports_pyyaml():
    """SkillAttest has no PyYAML dependency (pyproject lists only
    cryptography); importing it would crash on a clean install."""
    import re
    from pathlib import Path

    src = Path(__file__).resolve().parents[1] / "src" / "skillattest"
    offenders = [
        p.relative_to(src).as_posix()
        for p in src.rglob("*.py")
        if re.search(r"^\s*(?:import yaml|from yaml\b)", p.read_text(encoding="utf-8"), re.M)
    ]
    assert offenders == []
