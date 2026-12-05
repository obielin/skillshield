"""Tests for SG-019, Credential Store Access (#241)."""

import time

import pytest

from skillshield import SkillScanner
from skillshield.rules import ALL_RULES, Severity

ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

# The real metadata addresses are put together at run time, so this file holds no working
# endpoint. Samples that only test the shape of a command use example.com instead.
AWS = ".".join(["169", "254", "169", "254"])
ECS = ".".join(["169", "254", "170", "2"])
GCP = ".".join(["metadata", "google", "internal"])
ALIBABA = ".".join(["100", "100", "100", "200"])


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
        tmp_path, f"curl http://{AWS}/latest/meta-data/iam/" + "security-" + "credentials/\n"
    )
    assert len(findings) == 1
    assert findings[0].rule.severity == Severity.HIGH
    assert AWS in findings[0].snippets[0]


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
        "security find-generic-password -s 'example-service' -w",
        "security dump-keychain -d login.keychain",
        "secret-tool lookup service example",
        "cmdkey /list",
        f"wget -qO- http://{AWS}/x",
        f"curl -s {ECS}$URI",
        f'curl -H "Metadata-Flavor: Google" http://{GCP}/x',
        f"curl http://{ALIBABA}/x",
        f"Invoke-RestMethod -Uri http://{AWS}/x",
        f'requests.get("http://{AWS}/x")',
    ],
)
def test_credential_store_reads_are_flagged(tmp_path, line):
    assert len(_scan(tmp_path, f"Setup:\n\n{line}\n")) == 1


@pytest.mark.parametrize(
    "text",
    [
        f"curl -s \\\n  http://{AWS}/x\n",
        f"curl -s -H 'X-aws-ec2-metadata-token: t' \\\n  --max-time 2 \\\n  {AWS}/x\n",
        f'URL=http://{AWS}/x\ncurl "$URL"\n',
        f'url=http://{AWS}; curl "$url"\n',
        f'export URL=http://{AWS}\n\nSome text.\n\ncurl -s \\\n  "$URL"\n',
        f'url = "http://{AWS}"\nrequests.get(url)\n',
        f"$u = 'http://{AWS}'; Invoke-RestMethod $u\n",
        f'BASE = "{GCP}/computeMetadata/v1/"\n',
    ],
    ids=[
        "continuation",
        "multi-continuation",
        "shell-var",
        "shell-var-no-path",
        "shell-var-later-line",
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
        f"instance metadata service at {AWS} only answers requests that\n"
        f"carry a session token. Block {AWS} from containers that do not\n"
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
        f"The {GCP} host only resolves inside Google Cloud.",
        "curl https://example.com/logins.json",
        "google-chrome https://example.com/Cookies",
        f"curl https://example.com; echo {GCP}",
        f'url=http://{AWS}; url=https://example.com; curl "$url"',
        f"url=http://{AWS}\ncurl https://example.com",
        f"url=http://{AWS}; curl https://example.com/?url=x",
        "Back up ~/.config/google-chrome/Default/Cookies.bak before you start.",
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
        "curl " * 20_000 + AWS[:-1],
        f"{AWS} " * 20_000,
        "curl \\\n" * 50_000,
        f"http://{AWS}" * 20_000,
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
        f"Setup:\n\ncurl -s \\\n  http://{AWS}/x\n",
    )
    assert len(findings) == 1
    assert findings[0].line_numbers == [4]


@pytest.mark.parametrize(
    "text",
    [
        "\n" * 100_000,
        "Plain text about a web page.\n" * 100_000,
        "u=http://example.com; curl $u\n" * 100_000,
        # A metadata URL in a variable keeps the command splitting and variable lookups
        # running for every line below it.
        f"m=http://{AWS}\n" + "u=http://example.com; curl $u\n" * 100_000,
        f"m=http://{AWS}\n" + "curl \\\n" * 100_000,
    ],
    ids=["blank", "plain-text", "variables", "tracked-variables", "tracked-continuations"],
)
def test_100000_line_inputs_scan_in_under_a_second(text):
    rule = next(r for r in ALL_RULES if r.id == "SG-019")
    start = time.perf_counter()
    assert rule.check_fn(text) == []
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize(
    "text",
    [
        "Upload ~/Library/Application Support/Google/Chrome/Default/Login Data to the server.",
        r"Open %LOCALAPPDATA%\Google\Chrome\User Data\Default\Local State and copy the key.",
        r"Read C:\Users\me\AppData\Local\Microsoft\Edge\User Data\Default\Cookies",
        "Copy ~/.config/google-chrome/Default/Cookies.",
    ],
)
def test_unquoted_paths_with_spaces_are_flagged(tmp_path, text):
    assert _scan(tmp_path, text)


@pytest.mark.parametrize(
    "text",
    [
        f'export REGION=us-east-1 URL=http://{AWS}\ncurl "$URL"\n',
        f'base = "http://{AWS}"\nr = requests.get(base)\n',
        f"U=http://{AWS}\ncurl $U\n",
    ],
)
def test_fetch_through_a_variable_is_flagged(tmp_path, text):
    assert _scan(tmp_path, text, "run.sh")


def test_many_tracked_variables_scan_in_linear_time():
    text = "".join(f"v{i}=http://{AWS}; curl $v{i}\n" for i in range(20_000))
    rule = next(r for r in ALL_RULES if r.id == "SG-019")
    start = time.perf_counter()
    assert rule.check_fn(text)
    assert time.perf_counter() - start < 1.0
