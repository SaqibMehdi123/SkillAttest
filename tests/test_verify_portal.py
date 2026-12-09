"""verify.html: the in-browser verifier must agree byte for byte with the CLI.

Runs the page's own script under Node (skipped when Node is missing): the
canonical JSON it rebuilds, the Ed25519 check and the tree hashes must match
what Python signs and computes.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from skillattest.cert.signer import canonical_json, generate_keypair, load_private_key, sign_payload
from skillattest.testing.hash import canonical_tree_hash

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js not installed")

HARNESS = r"""
const fs = require("fs"), path = require("path");
globalThis.crypto = globalThis.crypto || require("crypto").webcrypto;
globalThis.atob = (s) => Buffer.from(s, "base64").toString("binary");
const L = require("./lib.js");
const dir = process.argv[2];
(async () => {
  const out = {};
  const src = fs.readFileSync(path.join(dir, "cert.json"), "utf8");
  const root = L.parseJSON(src);
  const bytes = new TextEncoder().encode(L.canonical(root.get("payload")));
  out.canonical = Buffer.from(bytes).toString("base64");
  const env = L.plain(root);
  const key = await crypto.subtle.importKey("raw", L.b64(env.public_key), { name: "Ed25519" }, false, ["verify"]);
  out.signature = await crypto.subtle.verify({ name: "Ed25519" }, key, L.b64(env.signature), bytes);
  const tampered = L.parseJSON(src.replace('"grade": "A"', '"grade": "B"'));
  const tb = new TextEncoder().encode(L.canonical(tampered.get("payload")));
  out.tampered = await crypto.subtle.verify({ name: "Ed25519" }, key, L.b64(env.signature), tb);
  const files = [];
  const base = path.join(dir, "coll");
  const mk = (b) => ({ arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.length), slice: (a, z) => mk(b.subarray(a, z)) });
  (function walk(d) {
    for (const n of fs.readdirSync(d)) {
      const p = path.join(d, n);
      if (fs.statSync(p).isDirectory()) walk(p);
      else files.push(Object.assign(mk(fs.readFileSync(p)), { webkitRelativePath: "coll/" + path.relative(base, p).split(path.sep).join("/") }));
    }
  })(base);
  const entries = await L.folderEntries(files);
  out.collection = await L.treeHash(entries, "");
  out.skills = {};
  for (const s of env.payload.skills) out.skills[s.name] = await L.treeHash(entries, s.path);
  try { L.parseJSON('{"a": 1, "a": 2}'); out.duplicate = "accepted"; } catch (e) { out.duplicate = "rejected"; }
  console.log(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
"""


def _page_library(dest: Path) -> None:
    page = (ROOT / "verify.html").read_text(encoding="utf-8")
    script = page[page.index('<script>\n"use strict";') + len("<script>\n") : page.rindex("</script>")]
    library = script[: script.index("const $ = (id)")]
    dest.write_text(
        library + "\nmodule.exports = {parseJSON, canonical, plain, sha256, b64, folderEntries, treeHash};\n",
        encoding="utf-8",
    )


def test_browser_verifier_matches_python(tmp_path):
    root = tmp_path / "coll"
    (root / "skills/a").mkdir(parents=True)
    (root / "skills/b/sub").mkdir(parents=True)
    (root / "skills/a/SKILL.md").write_bytes("line1\r\nline2\r\nété\n".encode())
    (root / "skills/a/bin.dat").write_bytes(b"\x00\x01\r\n\x02")
    (root / "skills/b/sub/Z.txt").write_text("z")
    (root / "skills/b/sub/a.txt").write_text("a")
    (root / "skills/b/_x.md").write_text("x")
    (root / ".skillattest").mkdir()
    (root / ".skillattest/cert.json").write_text("{}")
    (root / ".git").mkdir()
    (root / ".git/HEAD").write_text("ref: refs/heads/main")
    (root / "notgit/.git").mkdir(parents=True)
    (root / "notgit/.git/file").write_text("kept: no HEAD here")
    payload = {
        "grade": "A", "score": 97.0, "pass_rate": 1.0, "small": 1e-05, "big": 12345678901234567890, "neg": -0.5,
        "text": 'quote" back\\ nl\n tab\t ctrl\x01 é 😀 \u2028',
        "issued_at": "2026-12-09T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
        "zeta": {"b": [1, 2.5, {"y": None, "x": True}], "a": False}, "Émile": 1, "Zed": 2, "apple": 3,
        "skills": [
            {"name": "a", "path": "skills/a", "content_hash": canonical_tree_hash(root / "skills/a")},
            {"name": "b", "path": "skills/b", "content_hash": canonical_tree_hash(root / "skills/b")},
        ],
        "collection_hash": canonical_tree_hash(root),
    }
    priv, _ = generate_keypair(tmp_path / "keys", name="t")
    envelope = sign_payload(payload, load_private_key(priv))
    (tmp_path / "cert.json").write_text(json.dumps(envelope, indent=2, ensure_ascii=False), encoding="utf-8")
    _page_library(tmp_path / "lib.js")
    (tmp_path / "harness.js").write_text(HARNESS, encoding="utf-8")

    proc = subprocess.run(
        [NODE, str(tmp_path / "harness.js"), str(tmp_path)], capture_output=True, text=True, timeout=60, check=False
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    import base64

    assert base64.b64decode(out["canonical"]) == canonical_json(payload)
    assert out["signature"] is True and out["tampered"] is False
    assert out["collection"] == payload["collection_hash"]
    assert out["skills"] == {s["name"]: s["content_hash"] for s in payload["skills"]}
    assert out["duplicate"] == "rejected"


def test_page_never_inserts_certificate_data_as_html():
    page = (ROOT / "verify.html").read_text(encoding="utf-8")
    assert "innerHTML" not in page and "insertAdjacentHTML" not in page and "document.write" not in page
    assert "Content-Security-Policy" in page
