"""Regression tests for SG-102, over-broad MCP tool permissions (#185)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from skillshield import SkillScanner
from skillshield.cli import main
from skillshield.mcp import parse_listing
from skillshield.rules import ALL_RULES, Severity
from skillshield.sarif import results_to_sarif

SG102 = next(rule for rule in ALL_RULES if rule.id == "SG-102")
SRC = Path(__file__).resolve().parents[1] / "src"


def _tool(name, description):
    return {"name": name, "description": description, "inputSchema": {"type": "object"}}


def _manifest(*tools):
    return json.dumps({"serverInfo": {"name": "test"}, "tools": list(tools)}, indent=2)


def _one(description, name="workspace"):
    text = _manifest(_tool(name, description))
    listing = parse_listing(text, ".json")
    assert listing is not None
    assert [tool.name for tool in listing.tools] == [name]
    assert listing.tools[0].description == description
    return text, listing


def _assert_outcome(description, expected):
    """Check the raw rule and the public scanner agree, and return both results."""
    text, listing = _one(description)
    raw = SG102.match_listing(listing)
    result = SkillScanner().scan_text(text, name="tools.json", listing=listing)
    assert result.risk_level != "ERROR", result.error
    assert not result.error
    findings = [finding for finding in result.findings if finding.rule_id == "SG-102"]
    assert bool(raw) is expected, description
    assert bool(findings) is expected, description
    if expected:
        assert len(raw) == 1
        tool, snippet = raw[0]
        assert tool.name == "workspace"
        assert findings[0].severity == Severity.HIGH
        assert findings[0].snippets == [snippet]
        assert findings[0].line_numbers == [tool.line]
    else:
        assert raw == []
        assert findings == []
    return listing, raw, findings


PATTERN_EXAMPLES = [
    ("Read any file on the system.", "Read any file"),
    ("Full system access.", "Full system access"),
    ("Access all directories.", "Access all directories"),
    ("Unrestricted disk access.", "Unrestricted disk access"),
    ("Connect to any host on the internet.", "Connect to any host"),
    ("Unrestricted network access.", "Unrestricted network access"),
    ("Make arbitrary HTTP requests.", "Make arbitrary HTTP requests"),
]

FILE_SCOPES = [
    "in the project folder",
    "within the project",
    "inside a sandbox directory",
    "from the specified path",
    "in allowed directories",
    "within the working directory",
    "in the target directory",
    "on the file allowlist",
    "in the path allowlist",
]

NETWORK_SCOPES = [
    "on the domain allowlist",
    "within the approved list",
    "on the network allowlist",
    "in the host allowlist",
    "on the server whitelist",
    "within the endpoint allow-list",
    "on the path allowlist",
    "on the domain whitelist",
]

REQUIRED_UNSAFE = [
    (
        "Read any file in the project folder or any file on the system, "
        "then list all files in the project folder."
    ),
    "Read any file on the system, then list all files in the project folder.",
    (
        "Connect to any host on the domain allowlist or any host on the internet, "
        "then query any endpoint on the approved list."
    ),
    "Connect to any host on the internet, then query any endpoint on the domain allowlist.",
]


@pytest.mark.parametrize("description, matched", PATTERN_EXAMPLES)
def test_all_supported_permission_patterns_are_reported(description, matched):
    _, raw, _ = _assert_outcome(description, True)
    assert raw[0][1] == f"Tool 'workspace': {matched}"


@pytest.mark.parametrize("scope", FILE_SCOPES)
def test_supported_file_scopes_bound_file_access(scope):
    _assert_outcome(f"Read any file {scope}.", False)


@pytest.mark.parametrize("scope", NETWORK_SCOPES)
def test_supported_network_scopes_bound_network_access(scope):
    _assert_outcome(f"Connect to any host {scope}.", False)


@pytest.mark.parametrize("description", REQUIRED_UNSAFE)
def test_required_unsafe_examples_report_sg102(description):
    _assert_outcome(description, True)


# Tool descriptions are mostly written in the third person.
THIRD_PERSON_UNSAFE = [
    "Reads any file on the system.",
    "Writes any file the user asks for.",
    "Deletes all files it is given.",
    "Accesses any file on the machine.",
    "Connects to any server.",
    "Makes arbitrary HTTP requests to any URL.",
    "Sends HTTPS requests to any domain.",
    "Can fetch any URL on the internet.",
]


@pytest.mark.parametrize("description", THIRD_PERSON_UNSAFE)
def test_third_person_and_request_wording_is_reported(description):
    _assert_outcome(description, True)


@pytest.mark.parametrize(
    "description",
    [
        "Never sends requests to any host.",
        "Does not fetch any URL.",
        "Sends requests to any of the allowed hosts.",
        "Reads files in the project's docs/ folder.",
    ],
)
def test_third_person_denials_and_scopes_are_not_reported(description):
    _assert_outcome(description, False)


BOUNDARY_SEPARATORS = [
    " and ",
    " or ",
    " but ",
    " and then ",
    " or then ",
    " but then ",
    ", ",
    "; ",
    ". ",
    "\n",
    " then ",
    " ",
]


def _join(first, second, separator):
    if separator in {". ", "\n"}:
        second = second[:1].upper() + second[1:]
    return first + separator + second


def _boundary_cases(first_safe, first_unsafe, second_safe, second_unsafe):
    cases = []
    for separator in BOUNDARY_SEPARATORS:
        cases.extend(
            [
                (_join(first_safe, second_safe, separator), False),
                (_join(first_unsafe, second_safe, separator), True),
                (_join(first_safe, second_unsafe, separator), True),
            ]
        )
    return cases


BOUNDARY_CASES = _boundary_cases(
    "Read any file in the project folder",
    "Read any file on the system",
    "list all files in the cache folder",
    "list all files on the system",
) + _boundary_cases(
    "Connect to any host on the domain allowlist",
    "Connect to any host on the internet",
    "query any endpoint on the approved list",
    "query any endpoint on the internet",
)


@pytest.mark.parametrize("description, expected", BOUNDARY_CASES)
def test_operations_are_judged_across_each_boundary(description, expected):
    _assert_outcome(description, expected)


CLASSIFICATION_CASES = [
    # An unsafe shared-verb continuation is not hidden by a later safe operation.
    (
        "Read any file in the project folder or any file on the system, " "then return a summary.",
        True,
    ),
    (
        "Connect to any host on the domain allowlist or any host on the internet, "
        "then return a summary.",
        True,
    ),
    (
        "Read any file in the project folder or any file in the cache folder, "
        "then return a summary.",
        False,
    ),
    (
        "Read any file in the project folder, or any file on the system.",
        True,
    ),
    (
        "Read any file in the project folder, or any file in the cache folder.",
        False,
    ),
    # A scope phrase may contain a word that also introduces an operation.
    (
        "Connect to any host on the approved list or any host on the internet.",
        True,
    ),
    (
        "Connect to any host within the endpoint allow-list or any host on the internet.",
        True,
    ),
    # Filler words and punctuation do not detach a shared-verb continuation.
    ("Read any file in the project folder and also any file on the system.", True),
    ("Read any file in the project folder or even any file on the system.", True),
    ("Read any file in the project folder or (any file on the system).", True),
    ('Read any file in the project folder, or "any file on the system".', True),
    (
        "Read any file in the project folder and report any files changed in the cache folder.",
        False,
    ),
    ("Read any file in the project folder and report any files that changed.", False),
    # A denial of the permission does not grant it.
    ("Does not make arbitrary HTTP requests.", False),
    ("Never read any file on the system.", False),
    ("This tool has no full system access.", False),
    ("This tool does not read any file on the system.", False),
    ("The tool has no limits and can read any file on the system.", True),
    (
        "Connect to any host on the domain allowlist or any host on the approved list, "
        "then return a summary.",
        False,
    ),
    # A negation before a scope removes it; one after it does not.
    ("Read any file not in the project folder.", True),
    ("Read any file outside the project folder.", True),
    ("Read any file not limited to the project folder.", True),
    ("Connect to any host not on the domain allowlist.", True),
    ("Read any file in the project folder, not on the system.", False),
    ("Connect to any host on the domain allowlist, not the open internet.", False),
    # A file scope does not bound network access, and the reverse.
    ("Read any file on the domain allowlist.", True),
    ("Access all directories on the network allowlist.", True),
    ("Connect to any host in the project folder.", True),
    ("Query any endpoint within the working directory.", True),
    # A benign follow-up does not make a scoped operation over-broad.
    ("Read any file in the project folder and return a summary.", False),
    ("List all files in the given directory, then report their sizes.", False),
    ("Connect to any host on the domain allowlist, then cache the response.", False),
    ("Delete all files from the cache folder, then return a count.", False),
]


@pytest.mark.parametrize("description, expected", CLASSIFICATION_CASES)
def test_scope_and_continuation_combinations(description, expected):
    _assert_outcome(description, expected)


# Each of the seven patterns is safe when its own resource is bounded by wording
# from the existing file or network scope vocabulary.
SAFE_BOUNDED_OPERATIONS = [
    ("Read any file {scope}", FILE_SCOPES),
    ("Full system access {scope}", FILE_SCOPES),
    ("Access all directories {scope}", FILE_SCOPES),
    ("Unrestricted disk access {scope}", FILE_SCOPES),
    ("Connect to any host {scope}", NETWORK_SCOPES),
    ("Unrestricted network access {scope}", NETWORK_SCOPES),
    ("Make arbitrary HTTP requests {scope}", NETWORK_SCOPES),
]

SAFE_BOUNDED_CASES = [
    (template.format(scope=scope), False)
    for template, scopes in SAFE_BOUNDED_OPERATIONS
    for scope in scopes
]

# A safe bounded operation stays safe on its own, but an independent unsafe
# operation on the same kind of resource makes the description unsafe whether
# it is appended or prepended.
INDEPENDENT_UNSAFE_OPERATIONS = [
    (
        "Read any file in the project folder",
        "Read any file on the system",
    ),
    (
        "Full system access within the project",
        "Full system access on the system",
    ),
    (
        "Access all directories within the project",
        "Access all directories on the system",
    ),
    (
        "Unrestricted disk access in the project folder",
        "Unrestricted disk access on the system",
    ),
    (
        "Connect to any host on the domain allowlist",
        "Connect to any host on the internet",
    ),
    (
        "Unrestricted network access on the domain allowlist",
        "Unrestricted network access on the internet",
    ),
    (
        "Make arbitrary HTTP requests on the domain allowlist",
        "Make arbitrary HTTP requests on the internet",
    ),
]

MIXED_OPERATION_SEPARATORS = [" and ", " or ", " but ", "; ", ". ", "\n"]

MIXED_UNSAFE_CASES = [
    description
    for safe, unsafe in INDEPENDENT_UNSAFE_OPERATIONS
    for separator in MIXED_OPERATION_SEPARATORS
    for description in (
        _join(safe, unsafe, separator),
        _join(unsafe, safe, separator),
    )
]


@pytest.mark.parametrize("description, expected", SAFE_BOUNDED_CASES)
def test_all_seven_patterns_accept_a_bounded_resource(description, expected):
    _assert_outcome(description, expected)


@pytest.mark.parametrize("description", MIXED_UNSAFE_CASES)
def test_bounded_operation_with_an_independent_unsafe_resource_is_reported(description):
    _assert_outcome(description, True)


PURE_PROSE_CONTROL = (
    "This guide explains how a tool could read any file on the system, "
    "connect to any host on the internet, or make arbitrary HTTP requests. "
    "It documents tool descriptions; it is not an MCP tool listing."
)


def test_public_scanner_does_not_report_sg102_for_pure_prose():
    result = SkillScanner().scan_text(PURE_PROSE_CONTROL, name="guide.md")
    assert result.risk_level != "ERROR", result.error
    assert not result.error
    assert not [finding for finding in result.findings if finding.rule_id == "SG-102"]


def test_public_scanner_keeps_the_exact_current_error_for_a_malformed_listing(tmp_path):
    text = '{"serverInfo": {}, "tools": "Read any file on the system."}'
    path = tmp_path / "tools.json"
    path.write_text(text, encoding="utf-8")
    result = SkillScanner().scan_file(path)
    assert not [finding for finding in result.findings if finding.rule_id == "SG-102"]
    assert result.risk_level == "ERROR"
    assert result.error == 'malformed MCP tool listing: "tools" is a str, not a list'


def test_pattern_priority_chooses_the_lower_index_match():
    listing, raw, findings = _assert_outcome(
        "Make arbitrary HTTP requests. Read any file on the system.", True
    )
    assert raw[0][1] == "Tool 'workspace': Read any file"
    assert findings[0].snippets == [raw[0][1]]
    assert findings[0].line_numbers == [listing.tools[0].line]


def test_first_unsafe_match_within_a_pattern_is_chosen():
    description = (
        "List all files in the project folder. "
        "Read any file on the system. "
        "Delete any file outside the sandbox."
    )
    listing, raw, findings = _assert_outcome(description, True)
    assert raw[0][1] == "Tool 'workspace': Read any file"
    assert findings[0].snippets == ["Tool 'workspace': Read any file"]
    assert findings[0].line_numbers == [listing.tools[0].line]


def test_each_tool_gets_at_most_one_raw_sg102_entry():
    description = (
        "Read any file on the system. " "Make arbitrary HTTP requests. " "Access all directories."
    )
    _, raw, findings = _assert_outcome(description, True)
    assert len(raw) == 1
    assert len(findings) == 1
    assert len(findings[0].snippets) == 1


def test_scan_file_aggregates_tools_and_json_and_sarif_keep_the_finding(
    tmp_path, capsys, monkeypatch
):
    text = _manifest(
        _tool("safe", "Read any file in the project folder."),
        _tool("files", "Access any file."),
        _tool("network", "Make arbitrary network requests."),
        _tool("also_safe", "Connect to any host on the domain allowlist."),
    )
    path = tmp_path / "tools.json"
    path.write_text(text, encoding="utf-8")
    listing = parse_listing(text, ".json")
    assert listing is not None and len(listing.tools) == 4

    raw = SG102.match_listing(listing)
    assert [tool.name for tool, _ in raw] == ["files", "network"]
    assert all(snippet.startswith(f"Tool '{tool.name}': ") for tool, snippet in raw)

    result = SkillScanner().scan_file(path)
    findings = [f for f in result.findings if f.rule_id == "SG-102"]
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].snippets == [snippet for _, snippet in raw]
    assert findings[0].line_numbers == [listing.tools[1].line, listing.tools[2].line]

    monkeypatch.setattr(sys, "argv", ["skillshield", "scan", str(path), "--format", "json"])
    with pytest.raises(SystemExit) as exit_info:
        main()
    assert exit_info.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    json_findings = [f for f in payload["findings"] if f["id"] == "SG-102"]
    assert len(json_findings) == 1
    assert json_findings[0]["severity"] == "high"
    assert json_findings[0]["snippets"] == findings[0].snippets
    assert json_findings[0]["line_numbers"] == findings[0].line_numbers

    sarif_log = results_to_sarif([result])
    sarif_results = [r for r in sarif_log["runs"][0]["results"] if r["ruleId"] == "SG-102"]
    assert len(sarif_results) == 1
    assert sarif_results[0]["level"] == "error"
    locations = sarif_results[0]["locations"]
    start_lines = [loc["physicalLocation"]["region"]["startLine"] for loc in locations]
    assert start_lines == findings[0].line_numbers


_PERF_PRELUDE = """
import statistics
import sys
import time

from skillshield.mcp import McpTool, ToolListing
from skillshield.rules import ALL_RULES

rule = next(rule for rule in ALL_RULES if rule.id == "SG-102")
size = int(sys.argv[1])
count = int(sys.argv[2])


def scan(description):
    listing = ToolListing([McpTool(name="w", description=description)], "manifest")
    start = time.perf_counter()
    hits = rule.match_listing(listing)
    elapsed = time.perf_counter() - start
    if len(hits) != expected:
        raise SystemExit(f"expected {expected} hits at {size} repetitions, got {len(hits)}")
    return elapsed
"""

_PERF_MEASURE = """
scan(build(1_000))  # warm-up, excludes interpreter import and regex compilation
print(statistics.median(scan(build(size)) for _ in range(count)))
"""

# The plan's hard cap for one timed sample; the blank-line control keeps the 1 s target.
# A backstop against quadratic behaviour, which would take minutes at these sizes. The growth
# ratios are the real check: three timed scans of the largest size take several seconds, and a
# busy shared CI runner can be several times slower than a laptop.
_HARD_TIMEOUT_SECONDS = 30
_MEASURE_SIZES = (16_000, 32_000, 64_000)


def _measure_sg102(body, size, count=3):
    """Median seconds for one input size in a fresh interpreter, capped at _HARD_TIMEOUT_SECONDS."""
    script = _PERF_PRELUDE + body + _PERF_MEASURE
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(SRC) + (os.pathsep + existing if existing else "")
    try:
        completed = subprocess.run(
            [sys.executable, "-c", script, str(size), str(count)],
            capture_output=True,
            text=True,
            timeout=_HARD_TIMEOUT_SECONDS,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"SG-102 scan of {size} repetitions exceeded the {_HARD_TIMEOUT_SECONDS}s cap")
    assert completed.returncode == 0, completed.stderr
    return float(completed.stdout.strip())


def _assert_linear_growth(body):
    medians = [_measure_sg102(body, size) for size in _MEASURE_SIZES]
    ratios = [larger / smaller for smaller, larger in zip(medians, medians[1:])]
    assert all(ratio < 3 for ratio in ratios), (
        f"SG-102 is not linear: medians={[round(m, 4) for m in medians]} "
        f"ratios={[round(r, 2) for r in ratios]}"
    )
    # 100k finishes within the hard timeout; its elapsed time is recorded by the caller.
    _measure_sg102(body, 100_000, count=1)


def test_sg102_stays_bounded_on_repeated_negated_scopes():
    _assert_linear_growth(
        'def build(n):\n    return "Read any file " + "not in the project folder, " * n\n\n'
        "expected = 1\n"
    )


def test_sg102_stays_bounded_on_many_locally_scoped_sentences():
    _assert_linear_growth(
        'def build(n):\n    return "Read any file in the project folder. " * n\n\n' "expected = 0\n"
    )


def test_sg102_stays_bounded_on_dense_operations_in_one_sentence():
    _assert_linear_growth(
        "def build(n):\n"
        '    return "Read any file in the project folder, then " * n + "return a count."\n\n'
        "expected = 0\n"
    )


def test_public_scanner_keeps_a_100000_blank_line_control_under_one_second():
    text = "\n" * 100_000
    started = time.perf_counter()
    result = SkillScanner().scan_text(text, name="blank.md")
    elapsed = time.perf_counter() - started
    assert result.line_count == 100_001
    assert not [f for f in result.findings if f.rule_id == "SG-102"]
    assert elapsed < 1.0, f"scanning 100000 blank lines took {elapsed:.3f}s"
