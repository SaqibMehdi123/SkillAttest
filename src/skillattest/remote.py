"""Check a skill on GitHub before installing it.

``skillattest check https://github.com/owner/repo`` downloads the
repository's tarball into a private temporary folder, scans it, and deletes
it again. Nothing from the download is executed: remote checks are static
(no test suites run), and the skill's own ``.skillattest-ignore.yaml``
waivers are not applied, because a skill you have not reviewed must not be
able to waive its own findings.

Extraction is defensive: absolute paths, ``..`` components, links, devices
and names Windows cannot store are skipped, and the download, the unpacked
size and the number of files are capped.

Supported forms::

    https://github.com/owner/repo
    https://github.com/owner/repo.git
    https://github.com/owner/repo/tree/<ref>/<path>
    https://github.com/owner/repo/blob/<ref>/<path>/SKILL.md
    github.com/owner/repo

``<ref>`` is one path segment (a branch, tag or commit without ``/``).
Private repositories and higher rate limits: set ``GITHUB_TOKEN``.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from . import __version__
from .errors import ConfigError

__all__ = ["RemoteSource", "fetch_github", "is_remote", "parse_github_url"]

#: Compressed download cap.
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024
#: Unpacked size cap.
MAX_UNPACKED_BYTES = 400 * 1024 * 1024
MAX_FILES = 25_000
TIMEOUT_SECONDS = 60

_GITHUB_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
    r"(?P<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?"
    r"(?:/(?P<kind>tree|blob)/(?P<ref>[^/?#]+)(?:/(?P<path>[^?#]*))?)?/?(?:[?#].*)?$"
)
_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}
)
_BAD_NAME_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


@dataclass(frozen=True)
class GitHubRef:
    owner: str
    repo: str
    ref: str | None = None
    path: str = ""

    @property
    def display(self) -> str:
        text = f"github.com/{self.owner}/{self.repo}"
        if self.ref:
            text += f"@{self.ref}"
        if self.path:
            text += f"/{self.path}"
        return text


@dataclass
class RemoteSource:
    """A downloaded repository, valid inside :func:`fetch_github`."""

    url: str
    ref: GitHubRef
    commit: str
    root: Path
    warnings: list[str] = field(default_factory=list)

    @property
    def display(self) -> str:
        """``github.com/owner/repo@1a2b3c4/path`` (the commit actually checked)."""
        text = f"github.com/{self.ref.owner}/{self.ref.repo}"
        if self.commit:
            text += f"@{self.commit[:12]}"
        elif self.ref.ref:
            text += f"@{self.ref.ref}"
        if self.ref.path:
            text += f"/{self.ref.path}"
        return text

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "owner": self.ref.owner,
            "repo": self.ref.repo,
            "ref": self.ref.ref,
            "path": self.ref.path,
            "commit": self.commit,
        }


def is_remote(target: str | os.PathLike[str]) -> bool:
    """True for ``http(s)://`` URLs and ``github.com/...`` (never a local path)."""
    text = str(target)
    if re.match(r"(?i)^https?://", text):
        return True
    return text.lower().startswith(("github.com/", "www.github.com/")) and not Path(text).exists()


def parse_github_url(url: str) -> GitHubRef:
    m = _GITHUB_RE.match(url.strip())
    if not m:
        raise ConfigError(
            f"cannot check {url!r}: only GitHub repositories are supported "
            "(https://github.com/owner/repo or .../tree/<ref>/<path>)"
        )
    path = (m.group("path") or "").strip("/")
    if m.group("kind") == "blob" and path:
        # A link to a file (usually SKILL.md): check the folder it is in.
        path = str(PurePosixPath(path).parent).strip(".")
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise ConfigError(f"invalid path in {url!r}")
    return GitHubRef(m.group("owner"), m.group("repo"), m.group("ref"), "/".join(parts))


def _tarball_url(ref: GitHubRef) -> str:
    url = f"https://api.github.com/repos/{ref.owner}/{ref.repo}/tarball"
    if ref.ref:
        url += "/" + urllib.parse.quote(ref.ref, safe="")
    return url


def _download(ref: GitHubRef, dest: Path) -> None:
    headers = {"User-Agent": f"skillattest/{__version__}", "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(_tarball_url(ref), headers=headers)  # noqa: S310 - fixed https host
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response, open(dest, "wb") as out:  # noqa: S310 - fixed https host
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    raise ConfigError(
                        f"{ref.display} is larger than {MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB; "
                        "clone it and check the skill folder locally"
                    )
                out.write(chunk)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ConfigError(
                f"{ref.display} was not found (for a private repository, set GITHUB_TOKEN)"
            ) from None
        if exc.code in (403, 429):
            raise ConfigError(
                "GitHub refused the download (rate limit?): set GITHUB_TOKEN and try again"
            ) from None
        raise ConfigError(f"downloading {ref.display} failed: HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise ConfigError(f"downloading {ref.display} failed: {reason}") from None


def _safe_parts(name: str) -> list[str] | None:
    """Path parts below the archive's top folder, or None to skip the member."""
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        return None
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if len(parts) < 2 or ".." in parts:
        return None
    for part in parts[1:]:
        stem = part.split(".", 1)[0].lower()
        if stem in _WINDOWS_RESERVED or _BAD_NAME_CHARS.search(part) or part.endswith((" ", ".")):
            return None
    return parts[1:]


def _extract(archive: Path, dest: Path) -> tuple[str, str, list[str]]:
    """Unpack ``archive`` into ``dest``; returns ``(top folder, commit, warnings)``."""
    warnings: list[str] = []
    skipped_links = skipped_names = 0
    total = files = 0
    top = ""
    try:
        tar = tarfile.open(archive, "r:gz")
    except (tarfile.TarError, OSError) as exc:
        raise ConfigError(f"the downloaded archive is not readable: {exc}") from None
    with tar:
        for member in tar:
            if not top:
                top = member.name.replace("\\", "/").split("/", 1)[0]
            if member.name.replace("\\", "/").split("/", 1)[0] != top:
                skipped_names += 1
                continue
            if member.isdir():
                continue
            if not member.isfile():
                skipped_links += member.issym() or member.islnk()
                continue
            parts = _safe_parts(member.name)
            if parts is None:
                skipped_names += 1
                continue
            files += 1
            total += member.size
            if files > MAX_FILES or total > MAX_UNPACKED_BYTES:
                raise ConfigError(
                    "the repository is too large to check remotely; clone it and check the skill folder locally"
                )
            target = dest.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                continue
            with source, open(target, "wb") as out:
                shutil.copyfileobj(source, out)
        # GitHub records the full commit SHA as the archive's pax comment.
        commit = str(tar.pax_headers.get("comment", ""))
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        # Fallback: GitHub names the top folder owner-repo-<short sha>.
        m = re.search(r"-([0-9a-f]{7,40})$", top)
        commit = m.group(1) if m else ""
    if skipped_links:
        warnings.append(
            f"{skipped_links} symbolic or hard link(s) in the repository were not downloaded; "
            "clone it to check where they point"
        )
    if skipped_names:
        warnings.append(f"{skipped_names} file(s) with unsafe or unsupported names were skipped")
    return top, commit, warnings


def _remove_tree(path: Path) -> None:
    def on_error(func, target, _exc):
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except OSError:
            pass

    if not path.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=on_error)
    else:  # pragma: no cover - Python 3.10/3.11
        shutil.rmtree(path, onerror=on_error)


@contextmanager
def fetch_github(url: str) -> Iterator[RemoteSource]:
    """Download ``url`` to a temporary folder; it is deleted on exit."""
    ref = parse_github_url(url)
    workdir = Path(tempfile.mkdtemp(prefix="skillattest-remote-"))
    try:
        archive = workdir / "repo.tar.gz"
        _download(ref, archive)
        tree = workdir / "repo"
        tree.mkdir()
        _top, commit, warnings = _extract(archive, tree)
        archive.unlink()
        root = tree.joinpath(*ref.path.split("/")) if ref.path else tree
        if not root.is_dir():
            raise ConfigError(f"{ref.path!r} is not a folder in {ref.display}")
        yield RemoteSource(url=url, ref=ref, commit=commit, root=root, warnings=warnings)
    finally:
        _remove_tree(workdir)
