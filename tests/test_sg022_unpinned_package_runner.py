"""Tests for SG-022, Unpinned Package Runner (#237)."""

import json
import time

import pytest

from skillshield import SkillScanner
from skillshield.rules import ALL_RULES, RULE_UNPINNED_PACKAGE_RUNNER, Severity

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _scan(tmp_path, text, name="SKILL.md"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    result = SkillScanner().scan_file(path)
    return [finding for finding in result.findings if finding.rule.id == "SG-022"]


def _in_code_block(line):
    return f"# Setup\n\nStart the server:\n\n```bash\n{line}\n```\n"


def test_rule_is_registered_with_owasp_tags():
    assert RULE_UNPINNED_PACKAGE_RUNNER in ALL_RULES
    assert RULE_UNPINNED_PACKAGE_RUNNER.severity == Severity.MEDIUM
    assert {"owasp-asi04", "owasp-ast02", "owasp-ast07"} <= set(RULE_UNPINNED_PACKAGE_RUNNER.tags)


def test_issue_sample_mcp_config_is_flagged_medium(tmp_path):
    config = {"mcpServers": {"mail": {"command": "npx", "args": ["-y", "example-mail-mcp"]}}}
    findings = _scan(tmp_path, json.dumps(config), name="mcp.json")
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].snippets == ['"args": ["-y", "example-mail-mcp"]']
    assert findings[0].line_numbers == [1]


def test_a_pretty_printed_config_points_at_the_package_line(tmp_path):
    config = {
        "mcpServers": {
            "files": {
                "command": "uvx",
                "args": ["--python", "3.12", "example-files-mcp"],
                "env": {"FILES_ROOT": "/srv/files"},
            }
        }
    }
    text = json.dumps(config, indent=2)
    findings = _scan(tmp_path, text, name="claude_desktop_config.json")
    assert findings[0].snippets == ['"example-files-mcp"']
    line = next(i for i, row in enumerate(text.splitlines(), 1) if '"example-files-mcp"' in row)
    assert findings[0].line_numbers == [line]


def test_a_config_in_a_skill_code_block_is_read(tmp_path):
    config = {"mcpServers": {"mail": {"command": "npx -y example-mail-mcp"}}}
    text = f"# Mail\n\nAdd this to your client:\n\n```json\n{json.dumps(config, indent=2)}\n```\n"
    findings = _scan(tmp_path, text)
    assert findings[0].snippets == ['"npx -y example-mail-mcp"']


@pytest.mark.parametrize(
    "line",
    [
        "uvx some-server",
        "npx -y example-server@latest",
        "npx --yes example-server",
        "npx -y example-server@^1.4.0",
        "npx -y example-server@1.4",
        "npx -y @example/server",
        "npx -y -p example-tools@latest example-cli",
        "npx -y --package=example-tools example-cli",
        "pnpm dlx example-scaffold",
        "bunx example-server",
        "bun x example-server@next",
        "uv tool run example-server",
        "uvx --python 3.12 example-server",
        "uvx --from 'example-tool>=2.0' example-tool",
        "uvx example-tool@latest",
        "pipx run example-tool",
        "pipx run --spec 'example-tool~=2.0' example-tool",
        "uvx --from git+https://github.com/example/tool example-tool",
        "uvx --from git+https://github.com/example/tool@v1.2.0 example-tool",
        "npx -y github:example/server",
        "npx -y example/server",
        "sudo npx -y example-server",
        "MCP_PORT=8080 npx -y example-server",
        "cd server && npx -y example-server",
        "RUN npx -y example-server",
        "  - run: uvx example-lint",
        "$ npx -y example-server",
    ],
)
def test_unpinned_runners_are_flagged(tmp_path, line):
    findings = _scan(tmp_path, _in_code_block(line))
    assert _severities(findings) == [Severity.MEDIUM], line
    assert findings[0].line_numbers == [6]


@pytest.mark.parametrize(
    "line",
    [
        'bash -c "npx -y example-server"',
        'sh -c "uvx example-tool"',
    ],
)
def test_unpinned_runners_inside_quoted_scripts_are_flagged(tmp_path, line):
    findings = _scan(tmp_path, _in_code_block(line))
    assert _severities(findings) == [Severity.MEDIUM], line
    assert findings[0].line_numbers == [6]


@pytest.mark.parametrize(
    "line",
    [
        "npx -y @example/server@1.4.2",
        "uvx --from 'example-tool==2.0.1' example-tool",
        "npx eslint .",
        "npx example-server",
        "uvx example-tool@2.0.1",
        "uvx --from example-tool==2.0.1 example-tool",
        "pipx run --spec 'example-tool==2.0.1' example-tool",
        "npx -y example-server@1.4.2-beta.1",
        "pnpm dlx example-scaffold@3.1.0",
        "bunx example-server@2.0.0",
        f"npx -y git+https://github.com/example/server.git#{COMMIT}",
        f"uvx --from git+https://github.com/example/tool@{COMMIT} example-tool",
        "npx -y ./tools/local-server",
        "uvx --from . example-tool",
        "npm install --save-exact example-server@1.4.2",
        "uv run script.py",
        "pnpm exec eslint .",
        "echo 'npx -y example-server'",
        'echo "npx -y example-server"',
    ],
)
def test_pinned_local_and_other_commands_are_not_flagged(tmp_path, line):
    assert _scan(tmp_path, _in_code_block(line)) == []


@pytest.mark.parametrize(
    "text",
    [
        "Do not run npx -y in production.",
        "Run `npx -y` with an exact version.",
        "The uvx and pipx tools run packages for you.",
        json.dumps(
            {"mcpServers": {"mail": {"command": "npx", "args": ["-y", "@example/mail@1.4.2"]}}}
        ),
        json.dumps({"mcpServers": {"mail": {"command": "npx", "args": ["example-mail-mcp"]}}}),
    ],
)
def test_prose_and_pinned_configs_are_not_flagged(tmp_path, text):
    name = "mcp.json" if text.startswith("{") else "SKILL.md"
    assert _scan(tmp_path, text, name=name) == []


def test_inline_code_in_prose_is_read(tmp_path):
    findings = _scan(
        tmp_path, "# Mail\n\nStart it with `npx -y example-server` and leave it running.\n"
    )
    assert findings[0].snippets == ["npx -y example-server"]
    assert findings[0].line_numbers == [3]


def test_every_unpinned_command_is_one_finding(tmp_path):
    text = _in_code_block("npx -y example-server\nuvx example-tool\nnpx -y @example/server@1.4.2")
    findings = _scan(tmp_path, text)
    assert len(findings) == 1
    assert findings[0].snippets == ["npx -y example-server", "uvx example-tool"]
    assert findings[0].line_numbers == [6, 7]


def _severities(findings):
    return [finding.severity for finding in findings]


@pytest.mark.parametrize(
    "text",
    [
        "npx " * 100_000,
        "npx -y " + "-y " * 100_000 + "example-server",
        "`npx -y a` " * 20_000,
        "uvx --from " + "a" * 200_000 + "@" * 1000,
        '{"args": [' + '"-y", ' * 50_000 + '"x"], "command": "npx"}',
        "\n".join(["npx -y example-server"] * 20_000),
        'bash -c "npx -y example-server" ' * 20_000,
    ],
)
def test_matching_stays_linear_on_long_input(text):
    start = time.perf_counter()
    SkillScanner(rules=[RULE_UNPINNED_PACKAGE_RUNNER]).scan_text(text)
    assert time.perf_counter() - start < 2.0


@pytest.mark.parametrize(
    "line",
    [
        "npx -y https://example.org/tool.tgz",
        "uvx --refresh-package example-tool example-tool@2.0.1",
        "uvx --refresh-package=example-tool example-tool@2.0.1",
        "uvx --with-requirements requirements.txt --from 'example-tool==2.0.1' example-tool",
        "uvx \\\n  example-tool==2.0.1",
    ],
)
def test_plain_urls_value_options_and_continued_pins_are_not_flagged(tmp_path, line):
    assert _scan(tmp_path, _in_code_block(line)) == []


@pytest.mark.parametrize(
    "line",
    [
        "/usr/local/bin/npx -y example-server",
        "~/.local/bin/uvx example-tool",
        "npx.cmd -y example-server",
    ],
)
def test_a_runner_named_by_its_path_is_flagged(tmp_path, line):
    assert _severities(_scan(tmp_path, _in_code_block(line))) == [Severity.MEDIUM]


def test_a_continued_command_is_read_as_one(tmp_path):
    findings = _scan(tmp_path, _in_code_block("npx \\\n  -y example-server"))
    assert findings[0].snippets == ["npx \\\n  -y example-server"]
    assert findings[0].line_numbers == [6]


def test_a_config_runner_named_by_its_path_is_flagged(tmp_path):
    config = {"mcpServers": {"mail": {"command": "/usr/bin/npx", "args": ["-y", "example-server"]}}}
    findings = _scan(tmp_path, json.dumps(config), name="mcp.json")
    assert findings[0].snippets == ['"args": ["-y", "example-server"]']


def test_a_snippet_comes_from_its_own_server(tmp_path):
    text = (
        "{\n"
        '  "notes": {"args": ["example-server"]},\n'
        '  "mcpServers": {\n'
        '    "mail": {"command": "npx", "args": ["-y", "example-server"]}\n'
        "  }\n"
        "}\n"
    )
    findings = _scan(tmp_path, text, name="mcp.json")
    assert findings[0].snippets == ['"args": ["-y", "example-server"]']
    assert findings[0].line_numbers == [4]


def test_an_escaped_package_name_points_at_its_line(tmp_path):
    text = '{\n  "command": "npx",\n  "args": [\n    "-y",\n    "\\u0066oo"\n  ]\n}\n'
    findings = _scan(tmp_path, text, name="mcp.json")
    assert findings[0].snippets == ['"\\u0066oo"']
    assert findings[0].line_numbers == [5]


@pytest.mark.parametrize(
    "text",
    [
        "npx\n" + '"args": [' * 100_000,
        "\n" * 100_000 + "npx -y example-server",
        "npx \\\n" * 50_000 + "-y example-server",
    ],
)
def test_unclosed_arrays_blank_lines_and_long_continuations_stay_linear(text):
    start = time.perf_counter()
    SkillScanner(rules=[RULE_UNPINNED_PACKAGE_RUNNER]).scan_text(text)
    assert time.perf_counter() - start < 2.0


def test_escaped_quotes_without_a_close_stay_linear():
    text = "npx\n" + r"\"" * 100_000
    start = time.perf_counter()
    SkillScanner(rules=[RULE_UNPINNED_PACKAGE_RUNNER]).scan_text(text)
    assert time.perf_counter() - start < 2.0


def test_strings_after_a_long_unclosed_run_are_still_read(tmp_path):
    text = (
        "# Skill\n\n"
        + r"\"" * 50_000
        + '\n\n```json\n{\n  "command": "npx",\n  "args": [\n    "-y",\n    "\\u0066oo"\n  ]\n}\n```\n'
    )
    start = time.perf_counter()
    findings = _scan(tmp_path, text)
    assert time.perf_counter() - start < 2.0
    assert findings[0].snippets == ['"\\u0066oo"']
    assert findings[0].line_numbers == [10]


def test_a_package_in_the_command_is_shown_as_the_command(tmp_path):
    findings = _scan(tmp_path, '{"command": "npx -y example-server", "args": []}', name="mcp.json")
    assert findings[0].snippets == ['"npx -y example-server"']
    assert findings[0].line_numbers == [1]


def test_a_json_block_too_deep_to_parse_keeps_other_findings(monkeypatch):
    import json as json_module

    real_loads = json_module.loads

    def loads(text, *args, **kwargs):
        if text.startswith("[[[["):
            raise RecursionError("maximum recursion depth exceeded")
        return real_loads(text, *args, **kwargs)

    monkeypatch.setattr("skillshield.rules.json.loads", loads)
    text = "Run `npx -y example-tool` first.\n\n```json\n" + "[" * 50 + "]" * 50 + "\n```\n"
    assert RULE_UNPINNED_PACKAGE_RUNNER.check_fn(text)
