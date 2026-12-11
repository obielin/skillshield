# Running SkillShield in CI

The GitHub Action, GitHub code scanning, the Docker image, a pre-commit hook, and other CI systems.


The GitHub Action, GitHub code scanning, a pre-commit hook, and other CI systems.


## GitHub Action

Add this to a workflow to scan your skills on every push and pull request:

```yaml
name: SkillShield

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: skillshield-dev/skillshield@v1
        with:
          path: skills
```

**Choosing a version.** `@v1` always runs the latest 1.x release, so new rules reach your workflow without any change on your side. That keeps you protected, but a minor release can catch something the last one missed and fail a scan that passed before; each release's upgrade notes in the [changelog](../CHANGELOG.md) say what to expect. To upgrade on your own schedule, pin a release, such as `@v1.4.0`, and move the pin when you're ready. To try a new release without failing the build, set `fail-on: none` for a run: the findings still appear in the job summary and as annotations.

With the default `fail-on: high`, the step fails when any file is HIGH or CRITICAL; `fail-on: critical` fails on CRITICAL only, and `fail-on: medium` or `low` also fails the lower severities. A file counts as HIGH if its risk level is HIGH or it has a HIGH finding, so one HIGH finding fails the step even when its score alone would rate it MEDIUM. Flagged files are shown as annotations on the pull request and listed in the job summary. The log annotates the 50 worst files and the summary lists the same 50, plus up to 20 skipped paths with paths outside tooling directories first; the total counts stay in the table, and any list longer than that ends with `... and N more, not listed here`. Every list in the summary is capped and the totals stay in the table, which keeps the summary small on a scan with thousands of skipped or unreadable files. The caps limit how many entries are listed, not the length of each: a path or message is written as it is, so one very long path still takes its full width.

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | Files or directories to scan, one per line. Directories are scanned recursively; `.git` and `node_modules` are skipped, and a virtual environment with `pyvenv.cfg` is skipped for text files. Compiled Python is scanned wherever it sits. |
| `fail-on` | `high` | Fail at this level or above: `critical`, `high`, `medium`, `low` or `none`. |
| `min-severity` | `info` | Ignore findings below this severity. |
| `sarif-file` | a temporary file | Where to write the SARIF report. |
| `ignore-file` | `.skillshield-ignore` in the repository root, if there is one | Findings accepted after review, each with a reason. See [Accepting a reviewed finding](../README.md#accepting-a-reviewed-finding). |

| Output | What it holds |
|---|---|
| `risk-level` | The highest level found: `SAFE`, `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. |
| `scanned` | The number of files scanned. |
| `flagged` | The number of files with at least one finding. |
| `findings` | The total number of findings, not counting accepted ones. |
| `accepted` | The number of findings accepted in the ignore file. |
| `sarif-file` | The path of the SARIF report. |

The step exits with an error, whatever `fail-on` is set to, when a path does not exist or a file cannot be read. The action runs on Linux, macOS and Windows runners, and needs Python 3.10 or later, which GitHub-hosted runners already have.

## Show findings in GitHub code scanning

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # needed to upload SARIF
    steps:
      - uses: actions/checkout@v7
      - uses: skillshield-dev/skillshield@v1
        id: skillshield
        with:
          path: skills
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && steps.skillshield.outputs.sarif-file != ''
        with:
          sarif_file: ${{ steps.skillshield.outputs.sarif-file }}
          category: skillshield
```

The `if:` line uploads the report even when the scan step fails because of findings, and skips the upload when the scan stopped before writing a report. Findings then show under **Security > Code scanning alerts**, linked to the file and line.

## Docker

Each release is also published as a container image, for Intel and Arm, so SkillShield runs where Python isn't installed. Mount the folder to scan at `/scan`:

```bash
docker run --rm -v "$PWD:/scan" ghcr.io/skillshield-dev/skillshield scan .
docker run --rm -v "$PWD:/scan" ghcr.io/skillshield-dev/skillshield scan skills --format sarif > skillshield.sarif
```

Every scan option works the same way. Commands that write a file into the folder, such as `lock` and `accept`, need your own user: add `--user "$(id -u):$(id -g)"` after `--rm`. Use a version tag such as `ghcr.io/skillshield-dev/skillshield:1.5.0` for repeatable builds; `latest` follows the newest release. The image runs as a user without root rights, needs no network access, and carries a signed record of the release it was built from, which `gh attestation verify oci://ghcr.io/skillshield-dev/skillshield:1.5.0 --repo skillshield-dev/skillshield` checks.


## Pre-commit

[pre-commit](https://pre-commit.com) runs SkillShield on the skill files in each commit, before the commit is made. Add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/skillshield-dev/skillshield
    rev: v1.5.0
    hooks:
      - id: skillshield
```

Then run `pre-commit install` once. A commit with a HIGH or CRITICAL file stops, and the report says why.

The hook checks `SKILL.md` files anywhere, agent rule files (`.cursorrules`, `.windsurfrules`, `.roorules`, `.rules`), and every text file under a `skills`, `.claude`, `.cursor`, `.clinerules`, `.roo`, `.agents`, `.codex` or `.gemini` folder. To check other files, or to change when it fails, set `files` or `args`:

```yaml
      - id: skillshield
        files: ^agents/
        args: [--fail-on, medium, --ignore-file, .skillshield-ignore]
```

`skillshield scan` takes any number of files and folders, so the hook reports on all of them at once. `--ignore-file` applies here as it does to a scan you run yourself (see [Accepting a reviewed finding](../README.md#accepting-a-reviewed-finding)).

## Other CI systems

The same scan runs anywhere with Python 3.10 or later:

```bash
pip install skillshield
SKILLSHIELD_PATHS=skills SKILLSHIELD_SARIF_FILE=skillshield.sarif python -m skillshield.ci
```

It takes the settings above as environment variables (`SKILLSHIELD_PATHS`, `SKILLSHIELD_FAIL_ON`, `SKILLSHIELD_MIN_SEVERITY`, `SKILLSHIELD_SARIF_FILE`, `SKILLSHIELD_IGNORE_FILE`) and uses the same exit codes: 0 pass, 1 fail, 2 a missing path, an unreadable file, an invalid setting or an invalid ignore file.
