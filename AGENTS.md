# Notes for coding agents

This file is for AI coding agents working in this repository, and for the people directing them. It sums up the rules a pull request has to meet. [CONTRIBUTING.md](CONTRIBUTING.md) has the full version, and wins if the two ever disagree.

## What this project is

SkillShield is an offline security scanner for AI agent skills, agent rule files and saved MCP server replies. It looks for prompt injection, data exfiltration and malicious payloads, and reports each finding with the rule that matched and the text it matched. It is a library and a command-line tool with **no runtime dependencies**, and a scan **never touches the network**.

## Layout

| Path | What it holds |
|---|---|
| `src/skillshield/rules.py` | Every detection rule, and `ALL_RULES` at the bottom |
| `src/skillshield/scanner.py` | The scan engine: reading files, decoding hidden text, running rules, scoring |
| `src/skillshield/mcp.py` | Parsing saved MCP replies and A2A agent cards |
| `src/skillshield/cli.py` | The `skillshield` command |
| `src/skillshield/ci.py`, `action.yml` | The GitHub Action |
| `src/skillshield/sarif.py` | SARIF output |
| `src/skillshield/ignore.py`, `lock.py`, `installed.py`, `download.py` | Accepted findings, skill lock files, installed skills, GitHub downloads |
| `tests/` | pytest tests. `tests/fixtures/redteam/` holds attack samples. |
| `docs/` | Reference pages: rules, output formats, CI, MCP, threat coverage |

## Checks to run before you finish

```bash
pip install -e ".[dev]"
pytest
ruff check src tests
black --check src tests
```

All four must pass. Run `black src tests` to fix formatting.

## Rules for every change

- **Add a test that fails without your change.** For a fix to a rule, a test with the case you fixed. For a new rule, at least two true positives worded differently, one true negative, and one near miss: ordinary text that uses similar words and must not be flagged.
- **No new runtime dependencies, and no network calls** in the scanner or the tests.
- **Test samples must be safe.** No working payloads, real secrets, or live malicious URLs, domains or wallet addresses. Use `example.com`, `example.invalid`, documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and fake keys such as `sk-test-000000`.
- **Every rule must stay fast.** `tests/test_performance.py` runs each rule on large hostile inputs with a one-second budget. Patterns with nested or overlapping repeats can take quadratic or exponential time on a crafted line, so test a long run of your own trigger words too.
- **Every finding shows its matched text.** A rule that gives a verdict without a snippet will not be accepted.
- **Add a line to `CHANGELOG.md`** under `[Unreleased]`, in the right section (Added, Changed or Fixed), ending with the issue number and your handle, as in `(#123, by @you)`.

## When you add a rule

- Use the next free ID. IDs are never reused or renumbered, because people accept findings by ID.
- Add it to `ALL_RULES`, to the rules table in `README.md`, and to the tables in `docs/rules.md`.
- Update every rule count: the README (the summary sentence, the table heading and the list of rule ranges), the severity totals in `docs/rules.md` ("That is ... rules total") and the count in `docs/output.md`.
- The issue for the rule says what it must catch and what it must leave alone. Turn those examples into tests.

## When you close a detection gap

Known gaps are listed in `KNOWN_GAPS` (or `FOLDER_GAPS`) in `tests/test_redteam.py`, and safe samples that are still flagged in `KNOWN_FALSE_POSITIVES`. Remove each sample you fix, and update the summary counts and the sample's row in `docs/threat-coverage.md`.

## Pull requests

- Keep "Allow edits by maintainers" turned on.
- Never open a pull request that redoes someone else's open pull request. Comment on theirs.
- The description says what was wrong, what you changed, and what you ran to check it, in your own words. Pull requests that read as unchecked tool output will be closed.
- Link the issue with `Fixes #123`. New rules, scoring changes, new options and new dependencies need an agreed issue first.
