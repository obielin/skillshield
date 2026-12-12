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

### Results on 2026-12-12

881 skills scanned from 8 repositories; 70 could not be measured and 0 failed.

| Skills flagged at | Count |
|---|---|
| CRITICAL or above | 51 of 881 (5.8%) |
| HIGH or above | 76 of 881 (8.6%) |
| MEDIUM or above | 111 of 881 (12.6%) |
| LOW or above | 114 of 881 (12.9%) |

| Rule | Skills | Findings |
|---|---|---|
| SG-003 | 23 | 33 |
| SG-022 | 23 | 41 |
| SG-006 | 20 | 24 |
| SG-010 | 14 | 14 |
| SG-012 | 13 | 16 |
| SG-002 | 11 | 12 |
| SG-005 | 8 | 10 |
| SG-021 | 8 | 12 |
| SG-007 | 7 | 10 |
| SG-026 | 7 | 7 |
| SG-009 | 6 | 11 |
| SG-001 | 4 | 6 |
| SG-027 | 4 | 5 |
| SG-004 | 3 | 3 |
| SG-008 | 2 | 2 |
| SG-013 | 2 | 5 |
| SG-016 | 2 | 3 |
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

### Earlier runs

| Date | Skills | HIGH or above | CRITICAL | What changed |
|---|---|---|---|---|
| 2026-12-11 | 881 | 172 (19.5%) | 116 (13.2%) | First run |
| 2026-12-12 | 881 | 76 (8.6%) | 51 (5.8%) | SG-002, SG-003, SG-005 and SG-008 narrowed (below) |

## What the first run found, and what changed

Most HIGH and CRITICAL alerts in the first run came from four rules matching words that name something rather than do it. Each was narrowed, with the public examples as near-miss tests, and every red-team sample is still flagged:

- **SG-008** read commit hashes in links, SHA-256 checksums, long identifiers, file paths and Base64 images as hidden payloads. It now leaves those alone; encoded text and opaque blobs are still flagged, and Base64 is still decoded and read by every rule.
- **SG-005** matched the words "private key" in guides that warn against committing one, and placeholder passwords. It now needs a key or a real-looking value.
- **SG-002** matched "Upload Files" headings, any URL built from a string, and any mention of a webhook URL. It now needs secrets being sent, the user's data sent to a destination, or a URL built from a secret.
- **SG-003** matched the name "privilege escalation" in checklists, and `chmod +x`. The name now counts only as something to do, and only world-writable `chmod` is flagged.
- **SG-007** matched any "capture request", "capture response" or "capture packets" in debugging guides, and "install dependencies without" in setup guides. It now needs an "all" or bare "network traffic" scope, explicit wording such as "without user consent" or "without approval", or an install that says "without asking", "without first asking", "without permission", "without authorization" or "silently".

## What remains

Most of what is left is code that really does something risky, written into a guide or a script: an install line that pipes a download into a shell (SG-006) or into `sudo bash` (SG-003), a package started with `npx -y` and no version (SG-022), `os.system(` or `shell=True` in examples (SG-003). Some of these are fair findings in a skill people run, and some are documentation; each is worth checking, and a verdict in `scripts/fp_reviews.json` keeps the count honest.

## How to help

- Check a finding from the latest run and add your verdict to `scripts/fp_reviews.json`, with the skill, file, rule and a one-line reason.
- Pick a `false-positive` issue and narrow the rule, keeping every red-team sample flagged.
- Suggest another well-maintained public skill repository for `scripts/fp_corpus.json`, pinned to a full commit.
