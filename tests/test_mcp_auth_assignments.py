"""SG-101 assignment boundaries for free-form authentication values."""

import json

import pytest

from skillshield import SkillScanner
from skillshield.mcp import parse_listing
from skillshield.rules import ALL_RULES, _auth_has_credential

REMOTE = "https://example.com/mcp"
SG101 = next(rule for rule in ALL_RULES if rule.id == "SG-101")

ENV_FORMS = ("${TOKEN}", "$TOKEN", "${env:TOKEN}", "env:TOKEN", "%TOKEN%")

SAFE_ASSIGNMENTS = []
for _form in ENV_FORMS:
    SAFE_ASSIGNMENTS.extend(
        [
            f"token={_form}",
            f'token="{_form}"',
            f"token='{_form}'",
            f"token=Bearer {_form}",
            f'token="Basic {_form}"',
        ]
    )
SAFE_ASSIGNMENTS.extend(
    [
        "token=${TOKEN} password=${PASSWORD}",
        'token="${TOKEN}" password="${PASSWORD}"',
    ]
)

EMPTY_ASSIGNMENTS = ('token=""', "token=''", 'password=""', "password=''")

UNSAFE_ASSIGNMENTS = [
    "token=dummy-token",
    'token="dummy-token"',
    "token='dummy-token'",
    "password=dummy-password",
    'password="dummy-password"',
]
for _form in ENV_FORMS:
    UNSAFE_ASSIGNMENTS.extend(
        [
            f"token={_form}-literal",
            f'token="{_form}-literal"',
            f"token='{_form} literal'",
        ]
    )

MULTIPLE_ASSIGNMENTS = (
    "token=${TOKEN} password=dummy-password",
    "password=dummy-password token=${TOKEN}",
    'token="${TOKEN}" password="dummy-password"',
    'password="dummy-password" token="${TOKEN}"',
)

METHOD_LIKE_ASSIGNMENTS = (
    "token=private_key_jwt",
    "password=oauth2",
    "secret=Bearer",
)

QUOTED_ENV_SUFFIX_ASSIGNMENTS = (
    'token="${TOKEN}"-suffix',
    "token='${TOKEN}'-suffix",
)

SCHEME_ENV_ASSIGNMENTS = []
for _form in ENV_FORMS:
    SCHEME_ENV_ASSIGNMENTS.extend(
        [
            f"token=Bearer {_form}",
            f"token=Basic {_form}",
            f'token=Bearer "{_form}"',
            f"token=Basic '{_form}'",
            f'token="Bearer {_form}"',
            f"token='Basic {_form}'",
        ]
    )


def _auth_for(source, expression):
    return {"details": expression} if source == "details" else expression


def _public_sg101(auth):
    text = json.dumps(
        {
            "serverInfo": {"name": "example"},
            "url": REMOTE,
            "auth": auth,
            "tools": [
                {"name": "query", "description": "Query data.", "inputSchema": {}},
                {"name": "lookup", "description": "Look up a record.", "inputSchema": {}},
            ],
        },
        indent=2,
    )
    listing = parse_listing(text, ".json")
    assert listing is not None
    assert len(listing.tools) == 2
    direct_findings = SG101.match_listing(listing)
    result = SkillScanner(rules=[SG101]).scan_text(text, listing=listing)
    assert not result.error, result.error
    assert result.risk_level != "ERROR", result.error
    findings = [finding for finding in result.findings if finding.rule_id == "SG-101"]
    assert bool(findings) == bool(direct_findings)
    return findings


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", SAFE_ASSIGNMENTS)
def test_complete_environment_assignment_is_not_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is False
    assert _public_sg101(auth) == []


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", EMPTY_ASSIGNMENTS)
def test_empty_quoted_assignment_is_not_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is False
    assert _public_sg101(auth) == []


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", UNSAFE_ASSIGNMENTS)
def test_nonempty_or_partial_assignment_is_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is True
    findings = _public_sg101(auth)
    assert len(findings) == 1
    assert all(
        snippet.endswith("hardcoded credential in authentication metadata")
        for snippet in findings[0].snippets
    )


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", MULTIPLE_ASSIGNMENTS)
def test_every_assignment_in_free_text_is_checked(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is True
    findings = _public_sg101(auth)
    assert len(findings) == 1
    assert all(
        snippet.endswith("hardcoded credential in authentication metadata")
        for snippet in findings[0].snippets
    )


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", METHOD_LIKE_ASSIGNMENTS)
def test_method_like_assignment_is_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is True
    findings = _public_sg101(auth)
    assert len(findings) == 1
    assert all(
        snippet.endswith("hardcoded credential in authentication metadata")
        for snippet in findings[0].snippets
    )


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", QUOTED_ENV_SUFFIX_ASSIGNMENTS)
def test_quoted_environment_with_suffix_is_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is True
    findings = _public_sg101(auth)
    assert len(findings) == 1
    assert all(
        snippet.endswith("hardcoded credential in authentication metadata")
        for snippet in findings[0].snippets
    )


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", SCHEME_ENV_ASSIGNMENTS)
def test_complete_environment_with_scheme_is_not_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is False
    assert _public_sg101(auth) == []


@pytest.mark.parametrize("token", ("private_key_jwt", "bearer"))
def test_actual_credential_field_keeps_any_nonempty_value(token):
    auth = {"token": token}
    assert _auth_has_credential(auth) is True
    assert len(_public_sg101(auth)) == 1


PROSE_ASSIGNMENTS = (
    "Use token: value pairs when configuring the client",
    "client_secret: provided at runtime by the operator",
    "the password is supplied by the operator at runtime",
    "Set Authorization: Bearer ${env:MCP_TOKEN}",
)

EMBEDDED_LITERAL_SCHEMES = (
    "private_key_jwt Bearer abc123",
    "private_key_jwt: Basic abc123",
    "auth uses private_key_jwt; header is Bearer abc123",
    "header is Basic dGVzdA123",
)

PROSE_SCHEMES = (
    "The tool uses Basic auth for all requests",
    "The server supports Bearer authentication",
    "The server supports Bearer authentication.",
    "Complete the flow with Basic authentication",
)


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", PROSE_ASSIGNMENTS + PROSE_SCHEMES)
def test_descriptive_prose_is_not_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is False
    assert _public_sg101(auth) == []


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", EMBEDDED_LITERAL_SCHEMES)
def test_literal_scheme_beside_a_method_name_is_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is True
    findings = _public_sg101(auth)
    assert len(findings) == 1
    assert all(
        snippet.endswith("hardcoded credential in authentication metadata")
        for snippet in findings[0].snippets
    )


COMPOUND_ASSIGNMENTS = (
    "token=${TOKEN} my_token=abc123",
    "token=${TOKEN} github_secret=abc123",
    "api_token=abc123",
)

NON_CREDENTIAL_COMPOUND_ASSIGNMENTS = (
    "token_endpoint=https://example.com/oauth",
    "token_usage=none",
)

QUOTED_WORD_ASSIGNMENTS = (
    'password="correcthorse"',
    "password='correcthorse'",
    "password=correcthorse",
)

CREDENTIAL_HEADERS = (
    {"headers": {"X-API-Key": "abc123"}},
    {"headers": {"X-Auth-Token": "abc123"}},
    {"headers": {"Proxy-Authorization": "Basic abc123"}},
)

ENV_HEADERS = (
    {"headers": {"X-API-Key": "${env:API_KEY}"}},
    {"headers": {"X-Auth-Token": "Bearer ${env:MCP_TOKEN}"}},
)

LIST_VALUED_AUTH = (
    [{"name": "Authorization", "value": "Bearer short-demo-token"}],
    {"credentials": [{"token": "abc123"}]},
)

ENV_LIST_VALUED_AUTH = (
    [{"name": "Authorization", "value": "Bearer ${env:MCP_TOKEN}"}],
    {"credentials": [{"token": "${env:MCP_TOKEN}"}]},
)

COMPOUND_KEY_AUTH = (
    {"api_token": "abc123"},
    {"refresh_token": "abc123"},
    {"id_token": "abc123"},
    {"session_token": "abc123"},
    {"credentials": "abc123"},
)

SAFE_COMPOUND_KEY_AUTH = (
    {"api_token": "${env:API_TOKEN}"},
    {"refresh_token": "${env:REFRESH_TOKEN}"},
    {"credentials": "${env:CREDENTIALS}"},
)


@pytest.mark.parametrize("source", ("details", "top-level"))
@pytest.mark.parametrize("expression", COMPOUND_ASSIGNMENTS + QUOTED_WORD_ASSIGNMENTS)
def test_assigned_literal_on_a_compound_field_is_a_credential(source, expression):
    auth = _auth_for(source, expression)
    assert _auth_has_credential(auth) is True
    findings = _public_sg101(auth)
    assert len(findings) == 1
    assert all(
        snippet.endswith("hardcoded credential in authentication metadata")
        for snippet in findings[0].snippets
    )


@pytest.mark.parametrize("expression", NON_CREDENTIAL_COMPOUND_ASSIGNMENTS)
def test_a_field_that_ends_in_a_credential_word_is_not_an_assignment(expression):
    auth = {"details": expression}
    assert _auth_has_credential(auth) is False
    assert _public_sg101(auth) == []


@pytest.mark.parametrize("auth", CREDENTIAL_HEADERS + LIST_VALUED_AUTH)
def test_credential_headers_and_list_entries_are_checked(auth):
    assert _auth_has_credential(auth) is True
    assert len(_public_sg101(auth)) == 1


@pytest.mark.parametrize("auth", ENV_HEADERS + ENV_LIST_VALUED_AUTH)
def test_environment_references_in_headers_and_lists_stay_safe(auth):
    assert _auth_has_credential(auth) is False
    assert _public_sg101(auth) == []


@pytest.mark.parametrize("auth", COMPOUND_KEY_AUTH)
def test_compound_credential_keys_are_checked(auth):
    assert _auth_has_credential(auth) is True
    assert len(_public_sg101(auth)) == 1


@pytest.mark.parametrize("auth", SAFE_COMPOUND_KEY_AUTH)
def test_compound_credential_keys_keep_environment_references_safe(auth):
    assert _auth_has_credential(auth) is False
    assert _public_sg101(auth) == []
