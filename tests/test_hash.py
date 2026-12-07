"""Tests for content hashing: Vercel official vectors + canonical tree hash."""

from __future__ import annotations

import pytest

from skillattest.testing.hash import canonical_tree_hash, vercel_computed_hash

# Official test vectors from the Vercel skills CLI (vercel-labs/skills,
# tests/skill-hash.test.ts - "the vectors documented in README.md").
VECTORS = [
    ([], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ([("SKILL.md", b"# hi\n")], "93c36952d8843b33e68ae970ebabcc03e1687c9bb0dd1ecaf357060318952f55"),
    (
        [("docs/b.md", b"b\n"), ("SKILL.md", b"a\n")],
        "b22c4d22aa319d2924312fa18fcbfedc88fa89c74dbd8f298c683e1caf7b7f24",
    ),
]


class TestVercelOfficialVectors:
    @pytest.mark.parametrize("files,expected", VECTORS, ids=["empty", "single", "multi"])
    def test_vector(self, tmp_path, files, expected):
        for rel, content in files:
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        assert vercel_computed_hash(tmp_path) == expected

    def test_directory_of_vectors_matches_in_memory_ordering(self, tmp_path):
        """docs/b.md + SKILL.md layout reproduces the multi-file vector."""
        (tmp_path / "SKILL.md").write_bytes(b"a\n")
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "b.md").write_bytes(b"b\n")
        assert vercel_computed_hash(tmp_path) == VECTORS[2][1]


class TestVercelExclusions:
    def test_git_and_pycache_and_metadata_excluded(self, tmp_path):
        (tmp_path / "SKILL.md").write_bytes(b"a\n")
        before = vercel_computed_hash(tmp_path)
        (tmp_path / ".git").mkdir()
        (tmp_path / ".git" / "HEAD").write_text("ref")
        (tmp_path / "__pycache__").mkdir()
        (tmp_path / "__pycache__" / "x.pyc").write_bytes(b"\x00")
        (tmp_path / "metadata.json").write_text("{}")
        assert vercel_computed_hash(tmp_path) == before

    def test_crlf_normalized_for_text(self, tmp_path):
        crlf_dir = tmp_path / "crlf"
        lf_dir = tmp_path / "lf"
        crlf_dir.mkdir()
        lf_dir.mkdir()
        (crlf_dir / "SKILL.md").write_bytes(b"# hi\r\nthere\r\n")
        (lf_dir / "SKILL.md").write_bytes(b"# hi\nthere\n")
        assert vercel_computed_hash(crlf_dir) == vercel_computed_hash(lf_dir)

    def test_crlf_kept_for_binary(self, tmp_path):
        a = tmp_path / "a"
        b = tmp_path / "b"
        a.mkdir()
        b.mkdir()
        (a / "data.bin").write_bytes(b"\x00\x0d\x0a")
        (b / "data.bin").write_bytes(b"\x00\x0a")
        assert vercel_computed_hash(a) != vercel_computed_hash(b)

    @pytest.mark.symlinks
    def test_escaping_symlink_ignored(self, tmp_path):
        (tmp_path / "SKILL.md").write_bytes(b"a\n")
        before = vercel_computed_hash(tmp_path)
        outside = tmp_path.parent / "outside-secret.txt"
        outside.write_text("secret")
        (tmp_path / "escape.txt").symlink_to(outside)
        assert vercel_computed_hash(tmp_path) == before

    @pytest.mark.symlinks
    def test_broken_symlink_ignored(self, tmp_path):
        (tmp_path / "SKILL.md").write_bytes(b"a\n")
        before = vercel_computed_hash(tmp_path)
        (tmp_path / "broken").symlink_to(tmp_path / "nowhere")
        assert vercel_computed_hash(tmp_path) == before

    @pytest.mark.symlinks
    def test_directory_cycle_does_not_loop(self, tmp_path):
        (tmp_path / "SKILL.md").write_bytes(b"a\n")
        before = vercel_computed_hash(tmp_path)
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "loop").symlink_to(tmp_path)
        assert vercel_computed_hash(tmp_path) == before

    def test_sorting_by_path_bytes_not_locale(self, tmp_path):
        one = tmp_path / "one"
        two = tmp_path / "two"
        for d in (one, two):
            d.mkdir()
            (d / "b.md").write_bytes(b"1")
            (d / "B.md").write_bytes(b"2")
            (d / "ä.md").write_bytes(b"3")
        assert vercel_computed_hash(one) == vercel_computed_hash(two)


class TestCanonicalTreeHash:
    def test_differs_when_content_changes(self, tmp_path):
        (tmp_path / "SKILL.md").write_text("one\n")
        before = canonical_tree_hash(tmp_path)
        (tmp_path / "SKILL.md").write_text("one changed\n")
        assert canonical_tree_hash(tmp_path) != before

    def test_differs_when_file_added(self, tmp_path):
        (tmp_path / "SKILL.md").write_text("one\n")
        before = canonical_tree_hash(tmp_path)
        (tmp_path / "extra.txt").write_text("x")
        assert canonical_tree_hash(tmp_path) != before

    def test_extra_exclusions(self, tmp_path):
        # 0.2.2 security fix: only .skillattest is excluded. node_modules
        # and dot-folders change the hash (they are shipped content).
        (tmp_path / "SKILL.md").write_text("a\n")
        before = canonical_tree_hash(tmp_path)
        (tmp_path / ".skillattest").mkdir()
        (tmp_path / ".skillattest" / "cert.json").write_text("{}")
        assert canonical_tree_hash(tmp_path) == before  # artifacts excluded
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "x.js").write_text("x")
        assert canonical_tree_hash(tmp_path) != before  # shipped content hashed

    def test_framing_prevents_boundary_confusion(self, tmp_path):
        a = tmp_path / "a"
        a.mkdir()
        (a / "ab").write_bytes(b"c")
        b = tmp_path / "b"
        b.mkdir()
        (b / "a").write_bytes(b"bc")
        assert canonical_tree_hash(a) != canonical_tree_hash(b)

    def test_non_directory_raises(self, tmp_path):
        target = tmp_path / "file.txt"
        target.write_text("x")
        with pytest.raises(ValueError):
            vercel_computed_hash(target)
        with pytest.raises(ValueError):
            canonical_tree_hash(target)

    def test_cert_survives_crlf_checkout(self, tmp_path):
        """A certificate issued on LF stays valid after a CRLF checkout."""
        (tmp_path / "SKILL.md").write_bytes(b"# hi\nthere\n")
        lf_hash = canonical_tree_hash(tmp_path)
        (tmp_path / "SKILL.md").write_bytes(b"# hi\r\nthere\r\n")
        assert canonical_tree_hash(tmp_path) == lf_hash
