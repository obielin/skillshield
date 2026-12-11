"""The README's rules table and rule counts match the rules SkillShield ships."""

import re
from pathlib import Path

from skillshield.rules import ALL_RULES

README = Path(__file__).resolve().parent.parent / "README.md"
ROW = re.compile(r"\|\s*(SG-\d{3})\s*\|\s*([A-Z]+)\s*\|\s*(.+?)\s*\|")


def _what_it_detects() -> str:
    text = README.read_text(encoding="utf-8")
    start = text.index("\n## What it detects\n")
    return text[start : text.index("\n## ", start + 1)]


def _table_rows() -> list[str]:
    """The rules table, up to the first line that is not a row, as Markdown renders it."""
    lines = _what_it_detects().splitlines()
    header = lines.index("| Rule | Severity | Name |")
    rows = []
    for line in lines[header + 2 :]:
        if not line.startswith("|"):
            break
        rows.append(line)
    return rows


def test_rules_table_lists_every_rule_once_in_order():
    rows = [ROW.fullmatch(row) for row in _table_rows()]
    assert None not in rows
    listed = [match.groups() for match in rows]
    shipped = [(rule.id, rule.severity.name, rule.name) for rule in ALL_RULES]
    assert listed == sorted(shipped)


def test_rule_counts_match_the_rules_shipped():
    total = str(len(ALL_RULES))
    intro = re.search(r"checks for these patterns with (\d+) rules", README.read_text("utf-8"))
    assert intro and intro.group(1) == total
    section = re.match(r"\n## What it detects\n\n(\d+) rules\.", _what_it_detects())
    assert section and section.group(1) == total
