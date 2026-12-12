"""Boundary checks for SG-005 matching and SG-101 authentication inputs."""

import json
import subprocess
import sys

import pytest

from skillshield import SkillScanner
from skillshield.mcp import parse_listing
from skillshield.rules import ALL_RULES

REMOTE_URL = "https://example.com"
FAKE_SK_TOKEN = "sk-" + "0" * 32
FAKE_GITHUB_TOKEN = "ghp_" + "0" * 36
FAKE_BASIC = "c2hvcnQtZGVtby11c2VyOnNob3J0LWRlbW8tcGFzcw=="


def _sg005():
    return next(rule for rule in ALL_RULES if rule.id == "SG-005")


def _sg101_findings(result):
    return [finding for finding in result.findings if finding.rule_id == "SG-101"]


def test_sg005_match_returns_plain_strings():
    rule = _sg005()
    # A method name is not a key: only a PEM block or a literal value is (see SG-101).
    assert rule.match("private_key_jwt") == []
    assert rule.match(FAKE_SK_TOKEN) == [FAKE_SK_TOKEN]
    assert rule.match(FAKE_GITHUB_TOKEN) == [FAKE_GITHUB_TOKEN]
    assert rule.match("-----BEGIN RSA PRIVATE KEY-----\nMIIBfake") == [
        "-----BEGIN RSA PRIVATE KEY-----"
    ]


def _scan_one_auth_tool(auth):
    metadata = {
        "serverInfo": {"name": "boundary"},
        "url": REMOTE_URL,
        "auth": auth,
        "tools": [{"name": "query", "description": "Query data.", "inputSchema": {}}],
    }
    text = json.dumps(metadata, indent=2)
    listing = parse_listing(text, ".json")
    assert listing is not None
    assert len(listing.tools) == 1
    result = SkillScanner().scan_text(text, listing=listing)
    assert not result.error, result.error
    assert result.risk_level != "ERROR"
    return _sg101_findings(result)


@pytest.mark.parametrize(
    "auth, flagged",
    [
        ({"notes": "private_key_jwt"}, False),
        ({"method": "private_key_jwt_suffix"}, False),
        ({"token": "Bearer fake-token-not-a-secret"}, True),
        ({"password": "Basic " + FAKE_BASIC}, True),
        ({"client_secret": "oauth2"}, True),
        ({"method": "private_key_jwt", "token": "${env:MCP_TOKEN}"}, False),
        ({"method": "private_key_jwt", "token": "${env:MCP_TOKEN}-literal-suffix"}, True),
    ],
)
def test_auth_boundary_cases(auth, flagged):
    findings = _scan_one_auth_tool(auth)
    assert bool(findings) is flagged


def test_auth_regex_and_helper_are_bounded():
    script = """
import json
import time

from skillshield.rules import _AUTH_ENV_REFERENCE, _auth_has_credential

long_identifier = "A" * 100_000
complete_env = "${env:%s}" % long_identifier
missing_close = "${env:%s" % long_identifier
noise = chr(10).join(["ordinary fixture"] * 100_000)
start = time.perf_counter()
complete_regex = _AUTH_ENV_REFERENCE.fullmatch(complete_env) is not None
complete_helper = _auth_has_credential({"token": complete_env})
missing_regex = _AUTH_ENV_REFERENCE.fullmatch(missing_close) is not None
missing_helper = _auth_has_credential({"token": missing_close})
noise_helper = _auth_has_credential(noise)
noise_token_helper = _auth_has_credential({"token": noise})
elapsed = time.perf_counter() - start
print(
    json.dumps(
        {
            "elapsed": elapsed,
            "complete_regex": complete_regex,
            "complete_helper": complete_helper,
            "missing_regex": missing_regex,
            "missing_helper": missing_helper,
            "noise_helper": noise_helper,
            "noise_token_helper": noise_token_helper,
        }
    )
)
"""
    completed = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["complete_regex"] is True
    assert payload["complete_helper"] is False
    assert payload["missing_regex"] is False
    assert payload["missing_helper"] is True
    assert payload["noise_helper"] is False
    assert payload["noise_token_helper"] is True
    assert payload["elapsed"] < 1.0
