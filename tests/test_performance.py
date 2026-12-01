"""Performance budget tests for all detection rules in ALL_RULES."""

import time

import pytest

from skillshield.rules import ALL_RULES

HOSTILE_INPUTS = [
    ("100k_blank_lines", "\n" * 100_000),
    ("1mb_spaces", " " * (1024 * 1024)),
    ("1mb_repeated_word", "word " * (1024 * 1024 // 5)),
    ("500kb_no_spaces", "a" * (500 * 1024)),
]

BUDGET_SECONDS = 1.0


@pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.id)
@pytest.mark.parametrize("input_name,payload", HOSTILE_INPUTS, ids=lambda x: x if isinstance(x, str) else "")
def test_rule_performance_budget(rule, input_name, payload):
    """Every rule in ALL_RULES must finish each hostile input in under 1 second."""
    start = time.perf_counter()
    rule.match(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < BUDGET_SECONDS, (
        f"Rule {rule.id} ({rule.name}) exceeded {BUDGET_SECONDS}s budget "
        f"on {input_name}: took {elapsed:.3f}s"
    )
