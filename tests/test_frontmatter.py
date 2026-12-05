"""Unit tests for tolerant SKILL.md frontmatter parsing."""

from __future__ import annotations

from skillattest.formats.frontmatter import as_list, parse_frontmatter


class TestParseFrontmatter:
    def test_basic_fields_and_body(self):
        fm = parse_frontmatter(
            "---\nname: my-skill\ndescription: Does things.\n---\n\n# Body\n\nHello.\n"
        )
        assert fm.has_frontmatter is True
        assert fm.fields["name"] == "my-skill"
        assert fm.fields["description"] == "Does things."
        assert fm.body.lstrip().startswith("# Body")

    def test_keys_lowercased(self):
        fm = parse_frontmatter("---\nName: X\nALLOWED-TOOLS: Bash\n---\n")
        assert "name" in fm.fields
        assert "allowed-tools" in fm.fields

    def test_quoted_values_unquoted(self):
        fm = parse_frontmatter('---\nname: "quoted"\ndesc: \'single\'\n---\n')
        assert fm.fields["name"] == "quoted"
        assert fm.fields["desc"] == "single"

    def test_inline_comment_removed_outside_quotes(self):
        fm = parse_frontmatter("---\nname: value # comment\n---\n")
        assert fm.fields["name"] == "value"

    def test_hash_inside_quoted_value_kept(self):
        fm = parse_frontmatter('---\ndescription: "use #1 tool"\n---\n')
        assert fm.fields["description"] == "use #1 tool"

    def test_no_frontmatter(self):
        fm = parse_frontmatter("# Just markdown\n\nNo frontmatter here.\n")
        assert fm.has_frontmatter is False
        assert fm.fields == {}
        assert "Just markdown" in fm.body

    def test_unterminated_frontmatter_treated_as_body(self):
        fm = parse_frontmatter("---\nname: broken\n\nno closing fence\n")
        assert fm.has_frontmatter is False
        assert "no closing fence" in fm.body

    def test_ellipsis_closes_frontmatter(self):
        fm = parse_frontmatter("---\nname: x\n...\nbody text\n")
        assert fm.has_frontmatter is True
        assert fm.body.strip() == "body text"

    def test_leading_blank_lines_before_fence(self):
        fm = parse_frontmatter("\n\n---\nname: x\n---\nbody\n")
        assert fm.has_frontmatter is True
        assert fm.fields["name"] == "x"

    def test_multiline_continuation_value(self):
        fm = parse_frontmatter(
            "---\ndescription:\n  a long description that spans\n  multiple physical lines\n---\n"
        )
        assert "a long description" in fm.fields["description"]
        assert "multiple physical lines" in fm.fields["description"]

    def test_non_scalar_lines_skipped_gracefully(self):
        fm = parse_frontmatter(
            "---\nname: x\nmetadata:\n  nested: mapping\nallowed-tools: [Bash, Read]\n---\n"
        )
        assert fm.fields["name"] == "x"
        # inline list kept as raw string for as_list()
        assert "Bash" in fm.fields["allowed-tools"]

    def test_raw_block_preserved(self):
        fm = parse_frontmatter("---\nname: x\n  weird: nesting\n---\n")
        assert "weird: nesting" in fm.raw

    def test_tolerates_cRLF(self):
        fm = parse_frontmatter("---\r\nname: x\r\n---\r\nbody\r\n")
        assert fm.has_frontmatter is True
        assert fm.fields["name"] == "x"


class TestAsList:
    def test_bracketed_list(self):
        assert as_list("[Bash, Read, Grep]") == ["Bash", "Read", "Grep"]

    def test_comma_separated(self):
        assert as_list("a, b ,c") == ["a", "b", "c"]

    def test_empty(self):
        assert as_list("") == []
        assert as_list("[]") == []

    def test_strips_quotes(self):
        assert as_list('["Bash", \'Grep\']') == ["Bash", "Grep"]

    def test_single_value(self):
        assert as_list("Bash") == ["Bash"]
