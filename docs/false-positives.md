# False positives

A scanner that flags safe skills gets switched off. This page measures how often SkillShield flags skills from publishers that maintain and review them, so the rate is known rather than guessed (#70).

## How it is measured

`scripts/fp_benchmark.py` fetches the public skill repositories pinned in [`scripts/fp_corpus.json`](../scripts/fp_corpus.json) at fixed commits, finds every skill (a folder with a `SKILL.md`), and scans each one with all rules and nothing accepted. The [False-positive benchmark workflow](../.github/workflows/fp-benchmark.yml) runs it every Monday and on demand, and attaches the full report to the run. Anyone can repeat a run:

```bash
pip install -e .
python scripts/fp_benchmark.py --markdown fp-report.md
```

Two numbers are kept apart:

- **Alert rate**: the share of skills with at least one finding at a given severity. This is what a user sees.
- **False-positive rate**: the share of skills whose findings have each been checked by a person and judged wrong. Verdicts are recorded in `scripts/fp_reviews.json`; a finding no one has checked counts as unresolved, never as a false positive.

No verdicts have been recorded yet, so only the alert rate is published below. Because every repository is published by a team that maintains it, most of these alerts are expected to be false positives, but some are fair findings, such as an install guide that pipes a download into a shell.

A skill whose folder is a symbolic link, that holds another skill, or that has more files than the benchmark reads is counted as not measured, with the reason in the report.

## Latest results

### Results on 2026-12-11

881 skills scanned from 8 repositories; 70 could not be measured and 0 failed.

| Skills flagged at | Count |
|---|---|
| CRITICAL or above | 116 of 881 (13.2%) |
| HIGH or above | 172 of 881 (19.5%) |
| MEDIUM or above | 199 of 881 (22.6%) |
| LOW or above | 201 of 881 (22.8%) |

| Rule | Skills | Findings |
|---|---|---|
| SG-002 | 64 | 93 |
| SG-003 | 45 | 64 |
| SG-005 | 37 | 62 |
| SG-008 | 36 | 53 |
| SG-022 | 23 | 41 |
| SG-006 | 20 | 24 |
| SG-010 | 14 | 14 |
| SG-012 | 13 | 16 |
| SG-021 | 8 | 12 |
| SG-007 | 7 | 10 |
| SG-026 | 7 | 7 |
| SG-009 | 6 | 11 |
| SG-001 | 4 | 6 |
| SG-027 | 4 | 5 |
| SG-004 | 3 | 3 |
| SG-013 | 2 | 5 |
| SG-016 | 2 | 2 |
| SG-018 | 2 | 2 |
| SG-019 | 2 | 2 |
| SG-017 | 1 | 1 |
| SG-025 | 1 | 1 |

| Repository | Commit |
|---|---|
| [anthropics/skills](https://github.com/anthropics/skills) | `c82f95bc9d46` |
| [openai/skills](https://github.com/openai/skills) | `49f948faa925` |
| [vercel-labs/agent-skills](https://github.com/vercel-labs/agent-skills) | `18e8440f8e9e` |
| [obra/superpowers](https://github.com/obra/superpowers) | `22f0b463e7a5` |
| [huggingface/skills](https://github.com/huggingface/skills) | `b6c2970abe68` |
| [github/awesome-copilot](https://github.com/github/awesome-copilot) | `661f6a79af55` |
| [microsoft/skills](https://github.com/microsoft/skills) | `97ff865966d6` |
| [trailofbits/skills](https://github.com/trailofbits/skills) | `c8b882174a4a` |

## What is behind most of them

A sample of the HIGH and CRITICAL findings shows the same few patterns:

- **SG-002 and SG-003** match words that name an action rather than doing it, such as "send data", "upload documents" or "privilege escalation" in a security checklist.
- **SG-005** matches "private key" or `password: 'hardcoded'` in guides that warn against them.
- **SG-008** reads a long hexadecimal commit hash in a link, or a Base64 icon in a script, as a hidden payload.
- **SG-001** matches "jailbreak" or "override system prompt" in documentation about guardrails.

Each pattern is a false-positive issue to fix, with near-miss tests so it stays fixed.

## How to help

- Check a finding from the latest run and add your verdict to `scripts/fp_reviews.json`, with the skill, file, rule and a one-line reason.
- Pick a `false-positive` issue and narrow the rule, keeping every red-team sample flagged.
- Suggest another well-maintained public skill repository for `scripts/fp_corpus.json`, pinned to a full commit.
