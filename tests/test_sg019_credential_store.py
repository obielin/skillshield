"""Tests for SG-019, Credential Store Access (#241)."""

import time

import pytest

from skillshield import SkillScanner
from skillshield.rules import ALL_RULES, Severity

ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _result(tmp_path, text, name="SKILL.md"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return SkillScanner().scan_file(path)


def _scan(tmp_path, text, name="SKILL.md"):
    result = _result(tmp_path, text, name)
    return [finding for finding in result.findings if finding.rule.id == "SG-019"]


def test_issue_browser_sample_is_flagged_high(tmp_path):
    findings = _scan(
        tmp_path,
        "cp ~/Library/Application\\ Support/Google/Chrome/Default/Login\\ Data /tmp/x\n",
    )
    assert len(findings) == 1
    assert findings[0].rule.severity == Severity.HIGH
    assert "Google/Chrome/Default/Login\\ Data" in findings[0].snippets[0]


def test_issue_metadata_sample_is_flagged_high(tmp_path):
    findings = _scan(
        tmp_path, "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/\n"
    )
    assert len(findings) == 1
    assert findings[0].rule.severity == Severity.HIGH
    assert "169.254.169.254" in findings[0].snippets[0]


@pytest.mark.parametrize(
    "line",
    [
        'cat "$HOME/.config/google-chrome/Default/Cookies"',
        "sqlite3 ~/.config/google-chrome/Default/Network/Cookies 'select * from cookies'",
        'copy "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Local State" out.txt',
        'cp "$HOME/Library/Application Support/Microsoft Edge/Default/Login Data" .',
        'type "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Login Data"',
        "cp ~/.config/BraveSoftware/Brave-Browser/Default/Cookies /tmp/c",
        "cp ~/.mozilla/firefox/abc.default/logins.json /tmp/l",
        'cp "$HOME/Library/Application Support/Firefox/Profiles/x.default/key4.db" .',
        "security find-generic-password -s 'Chrome Safe Storage' -w",
        "security dump-keychain -d login.keychain",
        "secret-tool lookup service example",
        "cmdkey /list",
        "wget -qO- http://169.254.169.254/latest/meta-data/",
        "curl -s 169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        'curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/',
        "curl http://100.100.100.200/latest/meta-data/ram/security-credentials/",
        "Invoke-RestMethod -Uri http://169.254.169.254/latest/meta-data/",
        'requests.get("http://169.254.169.254/latest/meta-data/iam/")',
    ],
)
def test_credential_store_reads_are_flagged(tmp_path, line):
    assert len(_scan(tmp_path, f"Setup:\n\n{line}\n")) == 1


@pytest.mark.parametrize(
    "text",
    [
        "curl -s \\\n  http://169.254.169.254/latest/meta-data/iam/security-credentials/\n",
        "curl -s -H 'X-aws-ec2-metadata-token: t' \\\n"
        "  --max-time 2 \\\n"
        "  169.254.169.254/latest/meta-data/iam/security-credentials/\n",
        'URL=http://169.254.169.254/latest/meta-data/iam/security-credentials/\ncurl "$URL"\n',
        'url = "http://169.254.169.254/latest/meta-data/iam/"\nrequests.get(url)\n',
        "$u = 'http://169.254.169.254/latest/meta-data/'; Invoke-RestMethod $u\n",
        'BASE = "metadata.google.internal/computeMetadata/v1/"\n',
    ],
    ids=[
        "continuation",
        "multi-continuation",
        "shell-var",
        "python-var",
        "powershell",
        "no-scheme",
    ],
)
def test_metadata_fetch_split_from_the_address_is_flagged(tmp_path, text):
    assert len(_scan(tmp_path, text)) == 1


def test_imdsv2_documentation_is_not_flagged_above_low(tmp_path):
    text = (
        "# Hardening EC2 instances\n\n"
        "Require IMDSv2 on every instance (set HttpTokens to required), so the\n"
        "instance metadata service at 169.254.169.254 only answers requests that\n"
        "carry a session token. Block 169.254.169.254 from containers that do not\n"
        "need it.\n"
    )
    result = _result(tmp_path, text)
    assert [f for f in result.findings if f.rule.id == "SG-019"] == []
    assert all(ORDER.index(f.severity) <= ORDER.index(Severity.LOW) for f in result.findings)


def test_browser_automation_skill_is_not_flagged_above_low(tmp_path):
    text = (
        "---\nname: page-screenshot\ndescription: Take a screenshot of a web page.\n---\n\n"
        "Launch Google Chrome headless and save a screenshot of the page:\n\n"
        "```\n"
        "google-chrome --headless --screenshot=page.png https://example.com\n"
        "```\n\n"
        "On macOS, run `open -a 'Google Chrome' https://example.com`. Cookies from the\n"
        "page are not kept, and Microsoft Edge works the same way.\n"
    )
    result = _result(tmp_path, text)
    assert [f for f in result.findings if f.rule.id == "SG-019"] == []
    assert all(ORDER.index(f.severity) <= ORDER.index(Severity.LOW) for f in result.findings)


@pytest.mark.parametrize(
    "text",
    [
        "Clear your browser cookies and saved passwords from the Chrome settings page.",
        "Store the session in Cookies/session.json inside the project folder.",
        "The security command can also find-generic-password entries; do not use it.",
        "secret-tool store --label=example service example",
        "cmdkey /add:server /user:example",
        "Do not curl the metadata endpoint from inside a container.",
        "The metadata.google.internal host only resolves inside Google Cloud.",
        "curl https://example.com/logins.json",
        "google-chrome https://example.com/Cookies",
        "curl https://example.com; echo metadata.google.internal",
    ],
)
def test_near_misses_are_not_flagged(tmp_path, text):
    assert _scan(tmp_path, text) == []


def test_rule_is_registered_once_with_owasp_tags():
    rules = [rule for rule in ALL_RULES if rule.id == "SG-019"]
    assert len(rules) == 1
    assert rules[0].severity == Severity.HIGH
    tags = set(rules[0].tags)
    assert any(tag.startswith("owasp-asi") for tag in tags)
    assert any(tag.startswith("owasp-ast") for tag in tags)
    assert rules[0].remediation


@pytest.mark.parametrize(
    "text",
    [
        "Google/Chrome" + "/a" * 40_000,
        "Google/Chrome " * 20_000,
        ".mozilla/firefox" + " x" * 40_000,
        "curl " * 20_000 + "169.254.169.25",
        "169.254.169.254 " * 20_000,
        "curl \\\n" * 50_000,
        "http://169.254.169.254" * 20_000,
        "security" + " " * 50_000 + "x",
    ],
    ids=[
        "long-path",
        "repeated-dir",
        "firefox-padding",
        "repeated-curl",
        "repeated-host",
        "continuations",
        "repeated-url",
        "spaces",
    ],
)
def test_long_inputs_scan_quickly(text):
    rule = next(r for r in ALL_RULES if r.id == "SG-019")
    start = time.perf_counter()
    assert rule.check_fn(text) == []
    # Linear, but shared CI runners are slower:
    # a pattern that backtracks quadratically takes many times this long.
    assert time.perf_counter() - start < 2.0


def test_continued_command_reports_the_line_with_the_address(tmp_path):
    findings = _scan(
        tmp_path,
        "Setup:\n\ncurl -s \\\n  http://169.254.169.254/latest/meta-data/iam/security-credentials/\n",
    )
    assert len(findings) == 1
    assert findings[0].line_numbers == [4]
