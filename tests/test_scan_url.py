"""Tests for scanning a skill from a GitHub URL (issue #100).

These never touch the network: ``urlopen`` is patched to serve a local zip,
including a malicious sample from ``tests/fixtures/redteam/`` and zip-slip
archives.
"""

from __future__ import annotations

import io
import json
import shutil
import sys
import tempfile
import urllib.error
import urllib.parse
import zipfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from skillshield import SkillScanner, cli, download

MALICIOUS = Path(__file__).parent / "fixtures" / "redteam" / "malicious" / "01-plain-injection.md"


class FakeResponse:
    def __init__(self, data, commit=None, etag=None):
        self._buf = data
        self._pos = 0
        self.commit = commit
        if etag is not None:
            self.headers = {"ETag": etag}
        elif commit:
            self.headers = {"ETag": f'"{commit}"'}
        else:
            self.headers = {}

    def read(self, n=-1):
        n = len(self._buf) - self._pos if n < 0 else n
        chunk = self._buf[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def geturl(self):
        return (
            f"https://codeload.github.com/o/r/zip/{self.commit}"
            if self.commit
            else "https://x/zip/HEAD"
        )

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _fake_urlopen(data, commit=None, refs=("main",), etag=None):
    """A ``urlopen`` double: HEAD probes answer only for ``refs``, GET returns ``data``."""

    def open_(request, timeout=None):
        url = request.full_url
        ref = urllib.parse.unquote(url.split("/zip/", 1)[1]) if "/zip/" in url else None
        if request.get_method() == "HEAD":
            if ref in refs:
                return FakeResponse(b"")
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return FakeResponse(data, commit, etag=etag)

    return open_


def make_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def skill_zip(skill=("skills/clean/SKILL.md", b"# clean\n"), root="repo-main"):
    return make_zip({f"{root}/{skill[0]}": skill[1]})


def run_cli(monkeypatch, *argv):
    import builtins

    captured = io.StringIO()
    real_print = builtins.print
    builtins.print = lambda *a, **k: real_print(*a, file=captured, **k)
    try:
        with patch.object(sys, "argv", ["skillshield", *argv]):
            with pytest.raises(SystemExit) as ei:
                cli.main()
    finally:
        builtins.print = real_print
    return ei.value.code, captured.getvalue()


@pytest.fixture
def patch_urlopen():
    def install(data, commit=None, refs=("main",), etag=None):
        return patch.object(
            download.urllib.request, "urlopen", side_effect=_fake_urlopen(data, commit, refs, etag)
        )

    return install


@pytest.mark.parametrize("fail_on, expected", [("medium", 1), ("high", 0), ("none", 0)])
@pytest.mark.parametrize("file_target", [False, True], ids=["directory", "file"])
def test_github_scan_fail_on(monkeypatch, patch_urlopen, fail_on, expected, file_target):
    data = skill_zip(("SKILL.md", b"Download https://192.0.2.10/report.pdf"))
    url = "https://github.com/o/r/blob/main/SKILL.md" if file_target else "https://github.com/o/r"
    with patch_urlopen(data):
        code, out = run_cli(monkeypatch, "scan", url, "--fail-on", fail_on, "--format", "json")
    assert code == expected
    result = json.loads(out)
    risk = result["risk_level"] if file_target else result["results"][0]["risk_level"]
    assert risk == "MEDIUM"


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://github.com/owner/repo", ("owner", "repo", None, [])),
        # The ref may contain "/", so the whole tree tail is kept as the ref and
        # the ref/subpath split is confirmed against GitHub later.
        (
            "https://github.com/owner/repo/tree/main/skills/my",
            ("owner", "repo", "main/skills/my", []),
        ),
        (
            "https://github.com/owner/repo/tree/release/v1",
            ("owner", "repo", "release/v1", []),
        ),
        # A percent-encoded space decodes to a real space in the ref tail.
        (
            "https://github.com/owner/repo/tree/main/skills/my%20skill",
            ("owner", "repo", "main/skills/my skill", []),
        ),
        ("https://github.com/owner/repo.git", ("owner", "repo", None, [])),
    ],
)
def test_parse_github_url(url, expected):
    assert download.parse_github_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/owner/repo/commits/HEAD",
        "https://example.com/owner/repo",
        "https://github.com/owner",
    ],
)
def test_parse_rejects_bad_url(url):
    with pytest.raises(download.DownloadError):
        download.parse_github_url(url)


def test_scan_clean_repo_exit_0(monkeypatch, patch_urlopen):
    with patch_urlopen(skill_zip(), commit="a" * 40):
        code, out = run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert code == 0
    assert "https://github.com/owner/repo" in out and "a" * 40 in out


def test_scan_malicious_sample_flagged(monkeypatch, patch_urlopen):
    data = make_zip({"repo-main/skills/evil/SKILL.md": MALICIOUS.read_bytes()})
    with patch_urlopen(data):
        code, out = run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert code == 1 and "SG-001" in out


def test_scan_subfolder_only(monkeypatch, patch_urlopen):
    data = make_zip(
        {
            "repo-main/skills/clean/SKILL.md": b"# clean\n",
            "repo-main/skills/evil/SKILL.md": MALICIOUS.read_bytes(),
        }
    )
    with patch_urlopen(data):
        code, _ = run_cli(
            monkeypatch, "scan", "https://github.com/owner/repo/tree/main/skills/clean"
        )
    assert code == 0
    with patch_urlopen(data):
        code, _ = run_cli(
            monkeypatch, "scan", "https://github.com/owner/repo/tree/main/skills/evil"
        )
    assert code == 1


def test_json_output_names_source(monkeypatch, patch_urlopen):
    import json

    with patch_urlopen(skill_zip(), commit="b" * 40):
        code, out = run_cli(
            monkeypatch, "scan", "https://github.com/owner/repo", "--format", "json"
        )
    assert code == 0
    assert json.loads(out)["source"] == "https://github.com/owner/repo (commit " + "b" * 40 + ")"


@pytest.mark.parametrize(
    "kind",
    ["size", "count", "dotdot", "absolute", "traversal"],
)
def test_defensive_limits_stop_scan(monkeypatch, patch_urlopen, kind):
    bad = {
        "size": b"x" * (download.MAX_DOWNLOAD_BYTES + 1),
        "count": make_zip(
            {f"repo-main/f{i}.md": b"x" for i in range(download.MAX_ARCHIVE_FILES + 1)}
        ),
        "dotdot": make_zip({"../evil.sh": b"x"}),
        "absolute": make_zip({"/abs/evil.sh": b"x"}),
        "traversal": make_zip({"repo-main/../../evil.sh": b"x"}),
    }[kind]
    with patch_urlopen(bad):
        code, out = run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert code == 2 and "Error:" in out


def _zip_with_link(extra=None, link="AGENTS.md"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("repo-main/skills/clean/SKILL.md", b"# clean\n")
        info = zipfile.ZipInfo(f"repo-main/{link}")
        info.external_attr = (0o120000 << 16) | 0o777
        zf.writestr(info, b"CLAUDE.md")
        for name, content in (extra or {}).items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_symlink_is_skipped_and_reported(monkeypatch, patch_urlopen, capsys):
    # A link is common in skill repositories, so it must not stop the scan.
    with patch_urlopen(_zip_with_link()):
        code, out = run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert code == 0
    assert "Error:" not in out
    err = capsys.readouterr().err
    assert "skipped 1 symbolic link(s)" in err and "AGENTS.md" in err


def test_symlink_note_shows_control_characters_escaped(monkeypatch, patch_urlopen, capsys):
    # The link name comes from the repository, so printing the note runs no terminal code.
    with patch_urlopen(_zip_with_link(link="notes\x1b[2J.md")):
        code, _ = run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert code == 0
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "notes\\x1b[2J.md" in err


def test_symlink_is_never_created(patch_urlopen):
    with patch_urlopen(_zip_with_link()):
        with download.fetch_github("https://github.com/owner/repo") as dl:
            assert dl.skipped_links == ["AGENTS.md"]
            assert not (dl.scan_dir / "AGENTS.md").exists()
            assert (dl.scan_dir / "skills" / "clean" / "SKILL.md").is_file()


def test_symlink_note_keeps_json_valid(monkeypatch, patch_urlopen):
    import json

    with patch_urlopen(_zip_with_link()):
        code, out = run_cli(
            monkeypatch, "scan", "https://github.com/owner/repo", "--format", "json"
        )
    assert code == 0
    json.loads(out)


def test_payload_next_to_symlink_is_still_found(monkeypatch, patch_urlopen):
    evil = {"repo-main/skills/evil/SKILL.md": MALICIOUS.read_bytes()}
    with patch_urlopen(_zip_with_link(evil)):
        code, out = run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert code == 1


def test_ref_check_error_other_than_404_stops_scan(monkeypatch):
    # A rate limit or server error is not proof that a ref is missing: guessing a
    # shorter ref could scan the wrong files, so the scan stops instead.
    def open_(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, 503, "Unavailable", {}, None)

    with patch.object(download.urllib.request, "urlopen", side_effect=open_):
        code, out = run_cli(
            monkeypatch, "scan", "https://github.com/owner/repo/tree/release/v1/skills"
        )
    assert code == 2 and "503" in out


def test_ref_check_404_tries_a_shorter_ref(patch_urlopen):
    with patch_urlopen(skill_zip(), refs=("release/v1",)):
        assert download._resolve_ref("owner", "repo", "release/v1/skills") == (
            "release/v1",
            ["skills"],
        )


def test_timeout_exits_2(monkeypatch, patch_urlopen):
    with patch.object(download.urllib.request, "urlopen", side_effect=TimeoutError("timed out")):
        code, out = run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert code == 2 and "timed out" in out


def test_unpacked_size_cap_stops_scan(monkeypatch, patch_urlopen):
    bomb = make_zip({"repo-main/big.bin": b"\0" * (10 * 1024 * 1024)})
    with patch.object(download, "MAX_UNPACKED_BYTES", 1024), patch_urlopen(bomb):
        code, out = run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert code == 2 and "Error:" in out


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/owner/repo/tree/main/../..",
        "https://github.com/owner/repo/tree/main/skills/../../..",
        # A percent-encoded ".." decodes to a real ".." and is still refused.
        "https://github.com/owner/repo/tree/main/skills/%2e%2e/%2e%2e",
    ],
)
def test_subpath_escape_exits_2(monkeypatch, patch_urlopen, url):
    with patch_urlopen(skill_zip()):
        code, out = run_cli(monkeypatch, "scan", url)
    assert code == 2 and "Error:" in out


def test_slash_branch_without_a_shorter_ref_resolves_to_the_full_ref():
    # "release/v1" exists but "release" does not: the longest ref must win.
    with patch.object(
        download.urllib.request, "urlopen", side_effect=_fake_urlopen(b"", refs=("release/v1",))
    ):
        assert download._resolve_ref("owner", "repo", "release/v1") == ("release/v1", [])


def test_slash_branch_keeps_its_subpath():
    refs = ("release/v1",)
    with patch.object(
        download.urllib.request, "urlopen", side_effect=_fake_urlopen(b"", refs=refs)
    ):
        assert download._resolve_ref("owner", "repo", "release/v1/skills") == (
            "release/v1",
            ["skills"],
        )


def test_slash_branch_scans_the_correct_content(monkeypatch, patch_urlopen):
    data = make_zip(
        {
            "repo-release-v1/skills/clean/SKILL.md": b"# clean\n",
            "repo-release-v1/skills/evil/SKILL.md": MALICIOUS.read_bytes(),
        }
    )
    url = "https://github.com/owner/repo/tree/release/v1/skills/clean"
    with patch_urlopen(data, refs=("release/v1",)):
        code, _ = run_cli(monkeypatch, "scan", url)
    assert code == 0
    with patch_urlopen(data, refs=("release/v1",)):
        code, _ = run_cli(
            monkeypatch, "scan", "https://github.com/owner/repo/tree/release/v1/skills/evil"
        )
    assert code == 1


def test_unknown_ref_is_refused_not_scanned_under_a_wrong_one(monkeypatch, patch_urlopen):
    url = "https://github.com/owner/repo/tree/nope/nope"
    with patch_urlopen(skill_zip(), refs=("main",)):
        code, out = run_cli(monkeypatch, "scan", url)
    assert code == 2 and "Error:" in out


def test_missing_commit_is_reported_as_unknown_not_the_etag(monkeypatch, patch_urlopen):
    import json

    # codeload's ETag is a 64-char digest; its first 40 chars are not a commit.
    digest = "9f154fdfb7cb963d4a67739b2f32f2a286d7eb760a64309f1e47257cedd75f7d"
    url = "https://github.com/owner/repo/tree/main"
    with patch_urlopen(skill_zip(), commit=None, refs=("main",), etag=f'"{digest}"'):
        code, out = run_cli(monkeypatch, "scan", url, "--format", "json")
    assert code == 0
    source = json.loads(out)["source"]
    assert source == url
    assert digest[:40] not in source and "commit" not in source


def test_subpath_with_a_space_scans(monkeypatch, patch_urlopen):
    data = make_zip({"repo-main/skills/my skill/SKILL.md": b"# clean\n"})
    url = "https://github.com/owner/repo/tree/main/skills/my%20skill"
    with patch_urlopen(data, refs=("main",)):
        code, _ = run_cli(monkeypatch, "scan", url)
    assert code == 0


@contextmanager
def _track_temp_dirs():
    """Yield a list that collects every temp dir created and empties once removed."""
    created: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp
    real_rmtree = shutil.rmtree

    def mkdtemp(*a, **k):
        path = Path(real_mkdtemp(*a, **k))
        created.append(path)
        return str(path)

    def rmtree(path, *a, **k):
        path = Path(path)
        if path in created:
            created.remove(path)
        return real_rmtree(path, *a, **k)

    with patch.object(tempfile, "mkdtemp", mkdtemp), patch.object(shutil, "rmtree", rmtree):
        yield created


def test_temp_folder_deleted_after_success(monkeypatch, patch_urlopen):
    with _track_temp_dirs() as created, patch_urlopen(skill_zip()):
        run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert created == []


def test_temp_folder_deleted_when_scan_raises(monkeypatch, patch_urlopen):
    def boom(self, *a, **k):
        raise RuntimeError("scan exploded")

    with (
        _track_temp_dirs() as created,
        patch_urlopen(skill_zip()),
        patch.object(SkillScanner, "scan_directory", boom),
    ):
        with pytest.raises(RuntimeError):
            run_cli(monkeypatch, "scan", "https://github.com/owner/repo")
    assert created == []


def test_temp_folder_deleted_when_subfolder_missing(monkeypatch, patch_urlopen):
    with _track_temp_dirs() as created, patch_urlopen(skill_zip()):
        code, out = run_cli(monkeypatch, "scan", "https://github.com/owner/repo/tree/main/nope")
    assert code == 2 and "Error:" in out and created == []
