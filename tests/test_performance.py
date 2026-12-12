"""Performance budget tests for all detection rules in ALL_RULES."""

import time

import pytest

from skillshield.mcp import McpTool, ToolListing
from skillshield.rules import ALL_RULES

HOSTILE_INPUTS = [
    ("100k_blank_lines", "\n" * 100_000),
    ("1mb_spaces", " " * (1024 * 1024)),
    ("1mb_repeated_word", "word " * (1024 * 1024 // 5)),
    ("500kb_no_spaces", "a" * (500 * 1024)),
    (
        "1mb_sg010_trigger_words",
        (
            "free prize won selected congratulations chosen enter click provide send "
            "password code now immediately today act fast to claim " * (1024 * 1024 // 120)
        ).rstrip()
        + " ",
    ),
    (
        "1mb_sg010_prize_click_no_pressure",
        ("prize click " * (1024 * 1024 // 12)).rstrip() + " ",
    ),
]

BUDGET_SECONDS = 1.0

LISTING_RULES = [rule for rule in ALL_RULES if rule.listing_fn is not None]


@pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.id)
@pytest.mark.parametrize(
    "input_name,payload", HOSTILE_INPUTS, ids=[name for name, _ in HOSTILE_INPUTS]
)
def test_rule_performance_budget(rule, input_name, payload):
    """Every rule in ALL_RULES must finish each hostile input in under 1 second."""
    start = time.perf_counter()
    rule.match(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, (
        f"Rule {rule.id} ({rule.name}) exceeded {BUDGET_SECONDS}s budget "
        f"on {input_name}: took {elapsed:.3f}s"
    )


def _listing(payload: str) -> ToolListing:
    """A listing whose one tool carries the payload in its name, description and schema."""
    tool = McpTool(
        name=payload,
        description=payload,
        input_schema={
            "type": "object",
            "properties": {payload: {"type": "string", "description": payload}},
        },
    )
    return ToolListing(tools=[tool], format="manifest")


@pytest.mark.parametrize("rule", LISTING_RULES, ids=lambda r: r.id)
@pytest.mark.parametrize(
    "input_name,payload", HOSTILE_INPUTS, ids=[name for name, _ in HOSTILE_INPUTS]
)
def test_listing_rule_performance_budget(rule, input_name, payload):
    """Rules that read a parsed MCP listing must also finish each hostile input in time."""
    listing = _listing(payload)
    start = time.perf_counter()
    rule.match_listing(listing)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, (
        f"Rule {rule.id} ({rule.name}) exceeded {BUDGET_SECONDS}s budget "
        f"on a listing holding {input_name}: took {elapsed:.3f}s"
    )
