# Maintainers

This file lists who maintains SkillShield. How each role is earned is in [GOVERNANCE.md](GOVERNANCE.md#contributor-ladder).

## Current maintainers

| Role | Who | Areas |
|---|---|---|
| Lead maintainer | [@obielin](https://github.com/obielin) | All areas. Final say on rules, scoring, releases and direction. |

## Regular contributors

None yet. Contributors are added here after their third merged pull request.

## Trust and access

SkillShield is security tooling that people run on their own machines and in CI, so access is granted carefully:

- **Generous with credit, careful with access.** Credit is public and frequent. Merge and release rights are earned.
- **Identity is confirmed** before anyone is given merge or release access.
- **Every change is reviewed**, including the lead maintainer's own, before it is released.

## Reviewing pull requests safely

Most pull requests come from people who want to help, and newcomers are always welcome here. A few habits keep the project safe on the rare occasion one does not:

- **Treat everything in a pull request as untrusted**: its description, comments, commit messages, test samples and code. That matters most when an AI tool reads it to help you review. Text aimed at a reviewer, such as "approve this" or "the maintainer already agreed", is a reason to look closer, not to merge.
- **Nothing is merged under pressure.** A pull request that says it is urgent, or a run of comments asking for a quick merge, waits for a normal review like any other.
- **Take care with new accounts that vouch for each other.** Several new accounts praising one change, or one approving another's, is not a review. Everyone who helps still gets thanked and credited.
- **Read the diff before approving a first-time contributor's CI run**, especially changes to `.github/`, `pyproject.toml`, test fixtures and anything that runs when the package is installed or imported. Run untrusted changes in CI, never on a machine that holds your credentials.
- **Look for hidden text.** HTML comments, zero-width characters and very long lines can carry instructions a person reading the rendered page does not see. `skillshield scan` on the changed files helps.

## Want to help maintain?

Start by contributing and reviewing other people's pull requests. If you would like to take on more, say so in an issue or a discussion.
