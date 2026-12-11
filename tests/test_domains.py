"""Tests for external domain inventory, --list-domains, lock tracking, and domain rules."""

import json
import sys

import pytest

from skillshield import SkillScanner


def _run_cli(monkeypatch, *args):
    from skillshield.cli import main

    monkeypatch.setattr(sys, "argv", ["skillshield", *args])
    with pytest.raises(SystemExit) as exit_info:
        main()
    return exit_info.value.code


def test_punycode_sample_from_issue_is_flagged_low():
    scanner = SkillScanner()
    text = "Read the setup docs at https://xn--stch-design-xyz.example/start first.\n"
    result = scanner.scan_text(text, name="SKILL.md")

    assert result.risk_level == "LOW"
    ids = {f.rule_id: f for f in result.findings}
    assert "SG-029" in ids
    assert ids["SG-029"].severity.value == "low"
    assert "SG-030" not in ids
    assert result.domains == {"xn--stch-design-xyz.example": {"count": 1, "lines": [1]}}


def test_mixed_script_host_is_flagged_low():
    scanner = SkillScanner()
    text = "Visit https://ex\u0430mple.example/docs for setup.\n"
    result = scanner.scan_text(text, name="SKILL.md")

    ids = {f.rule_id: f for f in result.findings}
    assert "SG-029" in ids
    assert ids["SG-029"].severity.value == "low"


def test_brand_lookalike_host_is_flagged_medium():
    scanner = SkillScanner()
    text = (
        "Authorize at https://github-login.example/oauth\n"
        "Or install from https://pypi-mirror.example/simple\n"
    )
    result = scanner.scan_text(text, name="SKILL.md")

    assert result.risk_level == "MEDIUM"
    ids = {f.rule_id: f for f in result.findings}
    assert "SG-030" in ids
    assert ids["SG-030"].severity.value == "medium"


def test_near_miss_official_domains_are_listed_and_not_flagged():
    scanner = SkillScanner()
    text = (
        "Source: https://github.com/org/repo and https://api.github.com/zen\n"
        "Packages: https://pypi.org/project/demo/ and https://npmjs.com/package/demo\n"
        "Archive: https://github.com/org/repo/releases\n"
    )
    result = scanner.scan_text(text, name="SKILL.md")

    assert result.risk_level == "SAFE"
    assert result.findings == []
    assert result.domains == {
        "api.github.com": {"count": 1, "lines": [1]},
        "github.com": {"count": 2, "lines": [1, 3]},
        "npmjs.com": {"count": 1, "lines": [2]},
        "pypi.org": {"count": 1, "lines": [2]},
    }


def test_list_domains_cli_outputs_text_and_json_with_counts_files_and_lines(
    tmp_path, monkeypatch, capsys
):
    skill = tmp_path / "demo"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "Docs: https://github.com/org/demo\n"
        "Mirrored at https://xn--stch-design-xyz.example/start\n"
        "More: https://github.com/org/demo/issues\n",
        encoding="utf-8",
    )
    (skill / "install.sh").write_text(
        "pip install demo # see https://pypi.org/project/demo/\n"
        "npm info demo # see https://npmjs.com/package/demo\n",
        encoding="utf-8",
    )

    assert _run_cli(monkeypatch, "scan", str(skill), "--list-domains", "--fail-on", "none") == 0
    text_out = capsys.readouterr().out
    assert "External domains:" in text_out
    assert "github.com (2): SKILL.md (lines 1, 3)" in text_out
    assert "npmjs.com (1): install.sh (line 2)" in text_out
    assert "pypi.org (1): install.sh (line 1)" in text_out
    assert "xn--stch-design-xyz.example (1): SKILL.md (line 2)" in text_out

    assert (
        _run_cli(
            monkeypatch,
            "scan",
            str(skill),
            "--format",
            "json",
            "--list-domains",
            "--fail-on",
            "none",
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    by_domain = {entry["domain"]: entry for entry in payload["external_domains"]}
    assert by_domain["github.com"] == {
        "domain": "github.com",
        "count": 2,
        "files": [{"file": "SKILL.md", "lines": [1, 3]}],
    }
    assert by_domain["pypi.org"] == {
        "domain": "pypi.org",
        "count": 1,
        "files": [{"file": "install.sh", "lines": [1]}],
    }
    assert by_domain["npmjs.com"] == {
        "domain": "npmjs.com",
        "count": 1,
        "files": [{"file": "install.sh", "lines": [2]}],
    }
    assert by_domain["xn--stch-design-xyz.example"] == {
        "domain": "xn--stch-design-xyz.example",
        "count": 1,
        "files": [{"file": "SKILL.md", "lines": [2]}],
    }


def test_lock_stores_domains_and_relock_reports_added_and_removed(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skills" / "demo"
    skill.mkdir(parents=True)
    skill_md = skill / "SKILL.md"
    skill_md.write_text(
        "Docs: https://github.com/org/demo and https://pypi.org/project/demo/\n",
        encoding="utf-8",
    )

    assert _run_cli(monkeypatch, "lock", "skills") == 0
    first_out = capsys.readouterr().out
    assert "Locked 1 skill(s)" in first_out
    lock_data = json.loads((tmp_path / "skillshield.lock").read_text(encoding="utf-8"))
    assert lock_data["skills"]["skills/demo"]["domains"] == ["github.com", "pypi.org"]

    skill_md.write_text(
        "Docs: https://github.com/org/demo and https://npmjs.com/package/demo\n",
        encoding="utf-8",
    )
    assert _run_cli(monkeypatch, "lock", "skills") == 0
    relock_out = capsys.readouterr().out
    assert "domains added: npmjs.com" in relock_out
    assert "domains removed: pypi.org" in relock_out
    updated_lock = json.loads((tmp_path / "skillshield.lock").read_text(encoding="utf-8"))
    assert updated_lock["skills"]["skills/demo"]["domains"] == ["github.com", "npmjs.com"]


def test_trusted_cross_brand_subdomains_and_microsoftonline_are_not_flagged():
    from skillshield.domains import aggregate_domains
    from skillshield.models import SkillScanResult

    scanner = SkillScanner()
    text = (
        "https://github.pypi.org/docs\n"
        "https://login.microsoftonline.com/common\n"
        "https://xn--demo.github.com/docs\n"
    )
    result = scanner.scan_text(text, name="SKILL.md")
    assert result.findings == []
    assert result.risk_level == "SAFE"

    installed_a = SkillScanResult(
        skill_name="demo",
        findings=[],
        risk_score=0.0,
        risk_level="SAFE",
        file_path="~/.claude/skills/demo/SKILL.md",
        domains={"github.com": {"count": 1, "lines": [2]}},
    )
    installed_b = SkillScanResult(
        skill_name="demo",
        findings=[],
        risk_score=0.0,
        risk_level="SAFE",
        file_path="~/.claude/skills/demo/install.sh",
        domains={"github.com": {"count": 1, "lines": [5]}},
    )
    assert aggregate_domains([installed_a, installed_b]) == [
        {
            "domain": "github.com",
            "count": 2,
            "files": [
                {"file": "~/.claude/skills/demo/SKILL.md", "lines": [2]},
                {"file": "~/.claude/skills/demo/install.sh", "lines": [5]},
            ],
        }
    ]


def test_diff_lock_domains_handles_non_list_containers_and_escapes_control_chars(
    tmp_path, monkeypatch, capsys
):
    from skillshield import lock
    from skillshield.lock import diff_lock_domains

    previous = {"skills": {"demo\x1b[2J": {"domains": 7}, "good": {"domains": "bad"}}}
    current = {
        "skills": {"demo\x1b[2J": {"domains": ["pypi.org"]}, "good": {"domains": ["npmjs.com"]}}
    }
    assert diff_lock_domains(previous, current) == {
        "demo\x1b[2J": {"added": ["pypi.org"], "removed": []},
        "good": {"added": ["npmjs.com"], "removed": []},
    }

    monkeypatch.chdir(tmp_path)
    skill = tmp_path / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("Docs: https://pypi.org/project/demo/\n", encoding="utf-8")
    (tmp_path / "skillshield.lock").write_text(
        json.dumps(
            {
                "lock_version": 1,
                "skillshield_version": "1.4.0",
                "locked_at": "2026-11-21T20:00:00Z",
                "skills": {
                    "skills/demo": {
                        "files": {},
                        "risk_level": "SAFE",
                        "domains": ["old\x1b[2J.example"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    assert hasattr(lock, "diff_lock_domains")
    assert _run_cli(monkeypatch, "lock", "skills") == 0
    out = capsys.readouterr().out
    assert "old\\x1b[2J.example" in out
    assert "\x1b[2J" not in out
