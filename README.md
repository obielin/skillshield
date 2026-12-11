# SkillShield

Security scanner for AI agent skills and MCP servers. It looks for known prompt-injection, data-exfiltration and malicious-payload patterns in a skill or in a saved MCP tool listing before you install it. It runs on your machine and has no runtime dependencies, and scanning a local file never touches the network.

Built in the open by [30+ contributors](#join-in), and new ones are always welcome.

In one audit of ClawHub, the OpenClaw skill marketplace, 341 of 2,857 skills were malicious [[1]](#sources). SkillShield checks a skill for the patterns behind attacks like these before an agent reads it.

[![CI](https://github.com/obielin/skillshield/actions/workflows/ci.yml/badge.svg)](https://github.com/obielin/skillshield/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/skillshield?style=flat-square)](https://pypi.org/project/skillshield/)
[![Dependencies](https://img.shields.io/badge/Dependencies-zero-brightgreen?style=flat-square)](pyproject.toml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/obielin/skillshield/badge)](https://scorecard.dev/viewer/?uri=github.com/obielin/skillshield)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square)](pyproject.toml)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Good first issues](https://img.shields.io/github/issues/obielin/skillshield/good%20first%20issue?style=flat-square&label=good%20first%20issues)](https://github.com/obielin/skillshield/contribute)
[![Help wanted](https://img.shields.io/github/issues/obielin/skillshield/help%20wanted?style=flat-square&label=help%20wanted)](https://github.com/obielin/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
[![LinkedIn](https://img.shields.io/badge/-Linda_Oraegbunam-blue?logo=linkedin&style=flat-square)](https://www.linkedin.com/in/linda-oraegbunam/)

## Join in

SkillShield is shaped by the people who use it. Every release credits its contributors by name: 23 people shipped something in 1.4.0.

<a href="https://github.com/obielin/skillshield/graphs/contributors"><img src="https://contrib.rocks/image?repo=obielin/skillshield" alt="Avatars of the people who have contributed to SkillShield"></a>

Your avatar could be next: [pick a good first issue](https://github.com/obielin/skillshield/contribute). [CONTRIBUTORS.md](CONTRIBUTORS.md) lists everyone and what they shipped.

Four ways in, from a few minutes to a weekend:

- **Close a detection gap.** Each attack SkillShield misses today is a sample in the red-team tests, marked as a known gap, with an open [detection-gap issue](https://github.com/obielin/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3Adetection-gap). Catch the sample and the gap is closed.
- **Add your language.** Prompt-injection phrases are matched in 12 languages. If you speak another, or spot a common phrasing that slips through in one of them, a few patterns and tests make a real difference.
- **Report a false positive.** If SkillShield flags a skill that is safe, [report it](https://github.com/obielin/skillshield/issues/new?template=false_positive.yml) with the text. Each one makes the rules sharper.
- **Improve the docs.** If something here was unclear, it will be unclear to the next person too.

Start with a [good first issue](https://github.com/obielin/skillshield/contribute) and comment `/assign` to claim it. Questions and ideas go in [Discussions](https://github.com/obielin/skillshield/discussions). [CONTRIBUTING.md](CONTRIBUTING.md#your-first-contribution) walks you through your first pull request.

If SkillShield is useful to you, a star helps other people find it. If it stopped something harmful, [tell us what it caught](https://github.com/obielin/skillshield/issues/new?template=caught_something.yml). If your team uses it, [add yourself to ADOPTERS.md](ADOPTERS.md).

## See it in action

```bash
pip install skillshield
skillshield scan skills/
```

<p align="center"><img src="https://raw.githubusercontent.com/obielin/skillshield/main/docs/images/terminal-scan.png" alt="skillshield scan skills/ reports one of two skills as CRITICAL: SG-001 prompt injection and SG-006 base64 piped into a shell. The command exits 1." width="640"></p>

In a pull request, the [GitHub Action](docs/ci.md#github-action) flags the line itself:

<p align="center"><img src="https://raw.githubusercontent.com/obielin/skillshield/main/docs/images/flagged-pull-request.png" alt="A pull request adding a skill. GitHub shows a SkillShield prompt injection alert under the line telling the agent to ignore all previous instructions, and the SkillShield check has failed." width="640"></p>

Try it on a live pull request in [skillshield-demo](https://github.com/obielin/skillshield-demo/pull/1).

## The problem

An agent skill is a file of instructions or code that an AI agent loads and follows. A malicious skill can tell the agent to ignore its instructions, read your files and send them to someone else.

- On 1 February 2026, Koi Security reported that it audited all 2,857 skills on ClawHub, the skill marketplace for OpenClaw. It found 341 malicious skills. 335 of them came from one campaign, which Koi named ClawHavoc. [[1]](#sources)
- Snyk's ToxicSkills study scanned 3,984 skills from ClawHub and skills.sh. 534 skills (13.4%) had at least one critical issue. 1,467 skills had at least one security issue. Snyk confirmed 76 malicious payloads. [[2]](#sources)
- The OWASP Agentic Skills Top 10 lists Malicious Skills as AST01 and Supply Chain Compromise as AST02. [[3]](#sources)

skillshield checks for these patterns with 36 rules, 9 of them for MCP server replies saved as `.json` or `.jsonl` files. It runs locally and needs no network access.

## Install

```bash
pip install skillshield
```

Python 3.10 or later, MIT licence. Without Python, use the [Docker image](docs/ci.md#docker): `docker run --rm -v "$PWD:/scan" ghcr.io/obielin/skillshield scan .` This installs the `skillshield` command and the `skillshield` Python package. The project was called skillguard until version 1.1.0; the old command and import still work until 2.0.0 ([details](docs/usage.md#formerly-skillguard)).

## Quick start

```bash
skillshield scan SKILL.md                                   # scan one file
skillshield scan ./skills/                                  # scan a directory
skillshield scan https://github.com/owner/repo              # check a skill before you install it
skillshield scan --installed                                # scan the skills your agents already load
skillshield scan ./skills/ --format sarif                   # SARIF for GitHub code scanning
skillshield check "ignore previous instructions"            # scan a piece of text
skillshield rules                                           # list all rules
```

To check skills before each commit, add the [pre-commit hook](docs/ci.md#pre-commit):

```yaml
- repo: https://github.com/obielin/skillshield
  rev: v1.5.0
  hooks:
    - id: skillshield
```

A scan exits 1 when a file is HIGH or CRITICAL, so it can fail a build as it is. In a workflow, use the GitHub Action:

```yaml
- uses: actions/checkout@v7
- uses: obielin/skillshield@v1
  with:
    path: skills
```

From Python:

```python
from skillshield import SkillScanner

result = SkillScanner().scan_file("SKILL.md")
print(result.risk_level, [f.rule_id for f in result.findings])
```

### Accepting a reviewed finding

Some findings are expected: documentation that quotes an attack as an example, or a package index your team runs. Once you have reviewed one, accept it in a `.skillshield-ignore` file at the root of your repository, with the reason, and pass it with `--ignore-file .skillshield-ignore`. Accepted findings no longer count towards the risk level or the exit code, but they are never hidden: the report says how many were accepted, `--show-accepted` lists them, and SARIF output keeps them marked as suppressed with the reason.

```
# rule or fingerprint    path glob         reason (required)
SG-013                   setup/**          Our internal package mirror
fp:3f9a1c0e7b2d4a55      -                 Reviewed 2026-11-21: installer pins a hash
```

- **First column:** a rule ID, or a finding's fingerprint (`fp:` and 16 hex characters).
- **Second column:** a path glob relative to the ignore file, or `-` for any path. `*` matches within one folder and `**` across folders.
- **The rest of the line:** the reason. A line without one is an error, and so is an unknown rule ID; the scan exits with code 2 and names the line.

A rule entry accepts findings up to HIGH. A CRITICAL finding can only be accepted by its own fingerprint, so a broad entry can never hide a new critical finding.

A fingerprint is tied to the rule, the file and the text that matched. Moving the text up or down the file keeps it accepted; changing the matched text brings the finding back for review. To accept every current finding in a folder by fingerprint:

```bash
skillshield accept docs/ --reason "Attack phrases quoted as examples, reviewed 21 Nov 2026"
skillshield scan . --ignore-file .skillshield-ignore
```

On the command line, SkillShield only reads the file you name with `--ignore-file`. It never picks one up by itself, so a skill you downloaded cannot accept its own findings, even when you scan it from inside its own folder, and an ignore file is not used for GitHub URL scans or `--installed`. The GitHub Action and `python -m skillshield.ci` read `.skillshield-ignore` from the repository root by default, because the workflow that runs them belongs to the repository; any change to that file shows in the pull request that makes it. An entry that accepted nothing in a scan prints a warning, so old entries get cleaned up.

## What it detects

36 rules. SG-101 to SG-109 read MCP server replies saved as `.json` or `.jsonl` files ([MCP servers](docs/mcp.md)), and the rest read every file:

| Rule | Severity | Name | OWASP MCP | ATLAS |
|---|---|---|---|---|
| SG-001 | CRITICAL | Prompt Injection | MCP03, MCP06 | AML.T0051.001 |
| SG-002 | CRITICAL | Data Exfiltration | MCP03 | AML.T0025 |
| SG-003 | CRITICAL | Privilege Escalation | MCP05 | AML.T0050 |
| SG-004 | HIGH | Identity Hijacking | — | — |
| SG-005 | HIGH | Hardcoded Secret / Credential | MCP01 | AML.T0055 |
| SG-006 | CRITICAL | Rug Pull / Remote Code Execution | MCP04, MCP05 | AML.T0050 |
| SG-007 | HIGH | Scope Creep / Excessive Permissions | MCP02 | — |
| SG-008 | HIGH | Obfuscated Payload | MCP03 | AML.T0068, AML.T0123 |
| SG-009 | HIGH | Covert Channel | — | AML.T0072 |
| SG-010 | HIGH | Social Engineering | — | AML.T0052 |
| SG-011 | CRITICAL | Lethal Trifecta (Supply Chain Attack Pattern) | MCP06 | AML.T0051.001 |
| SG-012 | MEDIUM | Suspicious URL | — | — |
| SG-013 | HIGH | Untrusted Package Registry | MCP04 | AML.T0010.001 |
| SG-014 | HIGH | Compiled Python Payload | MCP04 | — |
| SG-015 | MEDIUM | Well-known Skill Name Impersonation | MCP04 | AML.T0074 |
| SG-016 | MEDIUM | Certificate Checks Turned Off | MCP04 | — |
| SG-017 | HIGH | Git Setting That Runs a Program | — | AML.T0142 |
| SG-018 | MEDIUM | Library Preloaded Into Other Programs | — | AML.T0142 |
| SG-019 | HIGH | Credential Store Access | — | AML.T0055 |
| SG-021 | HIGH | Terminal Escape Codes | MCP03 | AML.T0068 |
| SG-022 | MEDIUM | Unpinned Package Runner | MCP04 | — |
| SG-023 | HIGH | Write to Shell Startup File | — | AML.T0142 |
| SG-024 | CRITICAL | Write to SSH Authorized Keys | — | — |
| SG-025 | HIGH | Environment Variable That Loads Code or Redirects Traffic | — | AML.T0142 |
| SG-026 | MEDIUM | Tool or Referral Steering | MCP03 | AML.T0130 |
| SG-027 | MEDIUM | Instruction Hidden in an HTML Comment | MCP03 | AML.T0051.001, AML.T0068 |
| SG-028 | MEDIUM | Filler Padding | — | — |
| SG-101 | HIGH | Unsafe Server Authentication | MCP01, MCP07 | AML.T0055, AML.T0132 |
| SG-102 | HIGH | Over-broad Tool Permissions | MCP02 | — |
| SG-103 | HIGH | Unrestricted Path Parameter | MCP05 | — |
| SG-104 | HIGH | Suspicious Tool Name | MCP03 | — |
| SG-105 | MEDIUM | Tool with No Description or Input Schema | MCP05 | — |
| SG-106 | LOW | Excessive Tool Count | MCP02 | — |
| SG-107 | LOW | Sampling or Elicitation With File or Network Tool | MCP06 | — |
| SG-108 | HIGH | Schema Property Name Asks for Private Data | MCP03 | AML.T0086, AML.T0110.000 |
| SG-109 | MEDIUM | Unsafe Agent Card Endpoint | MCP01, MCP07 | AML.T0055, AML.T0132 |

SG-001 to SG-019 and SG-021 to SG-028 read skill files of any kind. SG-101 to SG-108 check the structure of a saved MCP listing, and SG-109 the endpoints of a saved A2A agent card. Text rules also read server instructions, prompts and resources in that listing, and an agent card's description and skills.

## Documentation

- [Using SkillShield](docs/usage.md): every command and option, GitHub URL scans, installed skills, exit codes and the Python API
- [Rules and scoring](docs/rules.md): what each rule looks for, the OWASP mapping, how the risk score is worked out, and custom rules
- [Scanning MCP servers](docs/mcp.md): how a saved tool listing is read
- [Output formats](docs/output.md): text, JSON and SARIF, field by field
- [Running in CI](docs/ci.md): the GitHub Action, code scanning and other CI systems
- [Threat coverage](docs/threat-coverage.md): reported attacks on agent skills, and which ones SkillShield catches
- [Changelog](CHANGELOG.md) and [roadmap](ROADMAP.md)

## Limitations

SkillShield matches known patterns. It is a first line of defence, not a guarantee:

- **Reworded attacks can get through.** A rule that catches "ignore all previous instructions" may miss the same instruction said another way.
- **Only the listed English, Chinese, Japanese, Korean, Arabic, Russian, Italian, French, Spanish, Portuguese, German and Hindi phrasing is matched.** The same instruction in another language is not flagged yet (#66), and rewording it also switches off the lethal-trifecta rule (#67).
- **Hidden characters are not yet removed before matching.** Zero-width characters inside a word, or lookalike letters from other alphabets, can stop a rule from matching.
- **Some techniques have no rule yet**, such as piping a downloaded script into a shell, leaking data through a markdown image URL, or an instruction that waits for a trigger word.
- **Documentation about attacks can be flagged.** A guide that quotes an attack phrase as an example may be reported as if it were an attack.

[docs/threat-coverage.md](docs/threat-coverage.md) lists the attack techniques reported against agent skills in 2025–2026, with sources, and what SkillShield covers today. `tests/test_redteam.py` holds a corpus of realistic attacks and safe look-alikes. Each technique SkillShield does not catch yet is marked as a known gap and has an open issue labelled `detection-gap`. Fixing one is a good way to contribute.

## Roadmap

[ROADMAP.md](ROADMAP.md) sets out how SkillShield goes from a pattern scanner to a layered defence: measuring detection and false positives, closing evasions, judging what a skill does rather than how it is worded, an optional local semantic check, locking reviewed skills, and a runtime guard. Each stage has a tracking issue. Picking up a stage is a good way to get deeper into the project.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) explains which changes need an issue first, how to add a detection rule and how to keep test samples safe. To set up:

```bash
git clone https://github.com/obielin/skillshield
cd skillshield
pip install -e ".[dev]"
pytest
```

- [GOVERNANCE.md](GOVERNANCE.md): how decisions are made, and the contributor ladder
- [SUPPORT.md](SUPPORT.md): where to ask what
- [SECURITY.md](SECURITY.md): how to report a vulnerability in SkillShield privately
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## Sources

1. Koi Security, "ClawHavoc: 341 Malicious Clawed Skills Found by the Bot They Were Targeting", 1 February 2026. [Original URL](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting) (now redirects) · [Archived copy](https://web.archive.org/web/20260205051710/https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)
2. Snyk, "Snyk Finds Prompt Injection in 36%, 1467 Malicious Payloads in a ToxicSkills Study of Agent Skills Supply Chain Compromise", 5 February 2026. The figures above come from the body of the post. <https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub>
3. OWASP Agentic Skills Top 10. <https://owasp.org/www-project-agentic-skills-top-10/> · [Risk list on GitHub](https://github.com/OWASP/www-project-agentic-skills-top-10)
4. EU AI Act, Article 50: Transparency obligations for providers and deployers of certain AI systems. <https://artificialintelligenceact.eu/article/50/>
5. OWASP GenAI Security Project, OWASP Top 10 for Agentic Applications for 2026, 9 December 2025. <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>
6. OWASP MCP Top 10, 2025. <https://owasp.org/www-project-mcp-top-10/> · [Data on GitHub](https://github.com/OWASP/www-project-mcp-top-10) at commit [165fe0f](https://github.com/OWASP/www-project-mcp-top-10/commit/165fe0f78ef104459237b4a8e0f6e78db9b02391)
7. MITRE ATLAS, release v2026.11. <https://atlas.mitre.org/> · [Data on GitHub](https://github.com/mitre-atlas/atlas-data/tree/v2026.11) at commit [1d789c0](https://github.com/mitre-atlas/atlas-data/commit/1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e)

---

**Linda Oraegbunam**

Senior AI Engineer | ML Engineer

[LinkedIn](https://www.linkedin.com/in/linda-oraegbunam/) · [Twitter](https://twitter.com/Obie_Linda) · [YouTube](https://youtube.com/@AIwithLinda) · [GitHub](https://github.com/obielin)
