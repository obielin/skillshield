"""
Run a SkillShield scan in CI and report the result.

This is what the SkillShield GitHub Action runs. It can also be used from any
CI system with ``python -m skillshield.ci``. Settings come from environment
variables, so CI inputs never have to be pasted into a shell command:

    SKILLSHIELD_PATHS         Files or directories to scan, one per line (default ".")
    SKILLSHIELD_FAIL_ON       Fail at this risk level or above:
                              critical, high, medium, low or none (default "high")
    SKILLSHIELD_MIN_SEVERITY  Ignore findings below this severity (default "info")
    SKILLSHIELD_SARIF_FILE    Write a SARIF 2.1.0 file here (optional)
    SKILLSHIELD_IGNORE_FILE   Accept the findings listed in this file (default:
                              .skillshield-ignore in the workspace, if there is one)
    SKILLSHIELD_WORKSPACE     Report paths relative to this directory
                              (default: GITHUB_WORKSPACE, or the current directory)

When running in GitHub Actions it also writes a job summary
(GITHUB_STEP_SUMMARY) and step outputs (GITHUB_OUTPUT).

Exit codes: 0 pass, 1 a skill is at or above the fail-on level, 2 a path does
not exist, a file could not be read, or a setting is invalid.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from skillshield.models import BatchScanReport, SkillScanResult, missing_source_note
from skillshield.rules import Severity, _escape_control_characters
from skillshield.sarif import report_to_sarif
from skillshield.scanner import (
    COMPILED_PYTHON_EXTENSIONS,
    SKILL_EXTENSIONS,
    SkillScanner,
    _dir_is_skipped,
    _is_agent_rule_file,
    _is_shebang_script,
    _is_tool_listing_file,
    _risk_level,
)

LEVELS = ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
FAIL_ON = {"none": None, "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
SEVERITIES = {s.value.lower(): s for s in Severity}

# The job summary is written to GITHUB_STEP_SUMMARY, which GitHub Actions caps
# at 1 MiB per step; an oversized summary fails to upload. A scan of a large
# repository can skip or flag thousands of files, so every list in the summary
# shows a bounded sample and keeps the total count.
MAX_UNSCANNED_LISTED = 20
MAX_FLAGGED_LISTED = 50
MAX_ERRORS_LISTED = 50


class SettingError(ValueError):
    """A setting has a value SkillShield does not accept."""


def _rank(level: str) -> int:
    return LEVELS.index(level) if level in LEVELS else -1


def _normalised(path: Path) -> Path:
    """A stable identity for a path, without changing the path used to read it."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        # A broken link or a symlink loop is reported as a missing path.
        return path


def _display_path(path: Path, workspace: Path) -> str:
    """The submitted path relative to the workspace, without following symlinks."""
    absolute = Path(os.path.abspath(path))
    root = Path(os.path.abspath(workspace))
    try:
        return absolute.relative_to(root).as_posix()
    except ValueError:
        return absolute.as_posix()


def _scan_identity(path: Path) -> tuple[Path, bool]:
    """Identity for deduplication: resolved target plus how the file is scanned."""
    return (_normalised(path), path.suffix.lower() in COMPILED_PYTHON_EXTENSIONS)


def _is_scanned(path: Path, root: Path) -> bool:
    """Whether a file under root belongs in a CI scan.

    Compiled Python is collected wherever it sits: bytecode is what a reader
    skips, and a directory name or a submitted pyvenv.cfg must not hide it.
    """
    suffix = path.suffix.lower()
    if suffix in COMPILED_PYTHON_EXTENSIONS:
        return True
    current = root
    for part in path.relative_to(root).parts[:-1]:
        current = current / part
        if _dir_is_skipped(current):
            return False
    return (
        suffix in SKILL_EXTENSIONS
        or _is_agent_rule_file(path)
        or _is_tool_listing_file(path)
        or _is_shebang_script(path)
    )


def _scan_paths(
    paths: list[str], workspace: Path, min_severity: Severity = Severity.INFO
) -> tuple[list[SkillScanResult], list[str], list[str]]:
    """Scan each path once and collect the files the directory policy skipped."""
    scanner = SkillScanner(min_severity=min_severity)
    results: list[SkillScanResult] = []
    missing: list[str] = []
    skipped: list[tuple[Path, str]] = []
    walk_error_displays: list[str] = []
    reported_walk_errors: set[Path] = set()
    scanned: set[tuple[Path, bool]] = set()
    for raw in paths:
        p = Path(raw)
        if not p.is_absolute():
            p = workspace / p
        # Keep p for reading: its suffix decides how the file is scanned. Only
        # key uses the resolved path, so aliases still count as one file.
        key = _normalised(p)
        directory = key.is_dir()
        if directory:
            # Path.rglob() can suppress traversal errors, including permission
            # errors on Python 3.10. Keep those failures visible to the Action.
            walk_errors: list[tuple[Path, OSError]] = []

            def record_walk_error(error: OSError) -> None:
                error_path = Path(error.filename) if error.filename else key
                if not error_path.is_absolute():
                    error_path = key / error_path
                walk_errors.append((error_path, error))

            all_files: list[Path] = []
            for root, _directories, filenames in os.walk(
                key,
                topdown=True,
                onerror=record_walk_error,
            ):
                all_files.extend(
                    path for path in (Path(root, name) for name in filenames) if path.is_file()
                )
            all_files.sort()
            keys = {f: _scan_identity(f) for f in all_files}
            displays = {f: _display_path(p / f.relative_to(key), workspace) for f in all_files}
            files = [f for f in all_files if keys[f] not in scanned and _is_scanned(f, key)]
            selected = {keys[f] for f in files}
            # A file an earlier input already scanned is not skipped: the
            # report must not call a file unscanned while its result is listed.
            skipped.extend(
                (f, displays[f])
                for f in all_files
                if keys[f] not in selected and keys[f] not in scanned
            )

            for error_path, error in walk_errors:
                identity = _normalised(error_path)
                if identity in reported_walk_errors:
                    continue
                reported_walk_errors.add(identity)
                try:
                    relative = error_path.relative_to(key)
                except ValueError:
                    display_path = error_path
                else:
                    display_path = p / relative
                display = _display_path(display_path, workspace)
                results.append(
                    SkillScanResult(
                        skill_name=display,
                        findings=[],
                        risk_score=0.0,
                        risk_level="ERROR",
                        error=str(error),
                    )
                )
                walk_error_displays.append(display)
        elif key.is_file():
            files = [] if _scan_identity(p) in scanned else [p]
        else:
            missing.append(raw)
            continue
        for f in files:
            scanned.add(_scan_identity(f))
            result = scanner.scan_file(f)
            # Name the file as it was submitted, not by the target of a symlink.
            display = p / f.relative_to(key) if directory else f
            result.skill_name = _display_path(display, workspace)
            results.append(result)
    unscanned = [display for f, display in skipped if _scan_identity(f) not in scanned]
    unscanned.extend(walk_error_displays)
    return results, missing, list(dict.fromkeys(unscanned))


def scan_paths(
    paths: list[str], workspace: Path, min_severity: Severity = Severity.INFO
) -> tuple[list[SkillScanResult], list[str]]:
    """Scan each path. Returns the results and the paths that do not exist."""
    results, missing, _ = _scan_paths(paths, workspace, min_severity)
    return results, missing


def decide(results: list[SkillScanResult], missing: list[str], fail_on: str | None) -> int:
    """Return the exit code for these results."""
    if missing or any(r.risk_level == "ERROR" for r in results):
        return 2
    if fail_on is None:
        return 0
    threshold = _rank(fail_on)
    return 1 if any(_rank(r.risk_level) >= threshold for r in results) else 0


def _effective_risk_level(result: SkillScanResult) -> str:
    """The risk level of a result, deriving one from findings when risk_level is ERROR."""
    if result.risk_level != "ERROR":
        return result.risk_level
    if not result.findings:
        return "SAFE"
    return _risk_level(result.risk_score, result.findings)


def _is_flagged(result: SkillScanResult) -> bool:
    """Whether a result carries reportable findings, even if the file had a read error."""
    return _effective_risk_level(result) != "SAFE"


def highest_level(results: list[SkillScanResult]) -> str:
    """The most severe risk level among the results, including findings on unreadable files."""
    if not results:
        return "SAFE"
    return max((_effective_risk_level(r) for r in results), key=_rank)


def _in_tooling_dir(name: str, workspace: Path) -> bool:
    """Whether a skipped path sits in a tooling or dependency directory.

    The directories are checked on disk, not by name alone: a skill can ship
    its own `.venv/` to pass off payload files as an environment, and only a
    directory that carries `pyvenv.cfg` is a real one. This is the same rule
    the scanner applies to the files it reads.
    """
    current = workspace
    for part in name.split("/")[:-1]:
        current = current / part
        if _dir_is_skipped(current):
            return True
    return False


def _visible_unscanned(unscanned: list[str], workspace: Path) -> list[str]:
    """The skipped paths worth showing first, bounded for the job summary.

    Tooling and dependency directories come last, so a payload outside them
    still reaches the list on a repository whose .git alone could fill it.
    """
    visible = [name for name in unscanned if not _in_tooling_dir(name, workspace)]
    hidden = [name for name in unscanned if _in_tooling_dir(name, workspace)]
    return (visible + hidden)[:MAX_UNSCANNED_LISTED]


_BACKTICK_RUN = re.compile(r"`+")


def _md_code(text: str, in_table: bool = False) -> str:
    """Text from the scanned tree as a Markdown code span it cannot break out of.

    A line break would end the table row or list item, so control characters are escaped.
    The fence is one backtick longer than the longest run in the text, so a backtick in a
    file name cannot close the span, and in a table a pipe is escaped so it cannot start a
    new cell. A name that starts or ends with a backtick is padded with a space, which
    Markdown strips again.
    """
    text = _escape_control_characters(text)
    if in_table:
        text = text.replace("|", "\\|")
    fence = "`" * (max((len(run) for run in _BACKTICK_RUN.findall(text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def summary_markdown(
    results: list[SkillScanResult],
    missing: list[str],
    fail_on: str | None,
    exit_code: int,
    unscanned: list[str] | None = None,
    workspace: Path | None = None,
) -> str:
    """A Markdown summary of the scan, for the GitHub job summary."""
    verdict = {0: "Passed", 1: "Failed", 2: "Error"}[exit_code]
    threshold = fail_on or "never"
    flagged = [r for r in results if _is_flagged(r)]
    errors = [r for r in results if r.risk_level == "ERROR"]
    unscanned = unscanned or []
    lines = [
        f"## SkillShield scan: {verdict}",
        "",
        f"Scanned {len(results)} file(s). Fails at: {threshold.lower()}.",
        "",
        "| Result | Count |",
        "|---|---|",
        f"| Highest risk level | {highest_level(results)} |",
        f"| Flagged files | {len(flagged)} |",
        f"| Unreadable files | {len(errors)} |",
        f"| Missing paths | {len(missing)} |",
        f"| Unscanned files | {len(unscanned)} |",
        f"| Accepted findings | {sum(len(r.accepted) for r in results)} |",
        "",
    ]
    if flagged:
        lines += ["| File | Risk | Score | Findings |", "|---|---|---|---|"]
        ordered = sorted(flagged, key=lambda r: (-_rank(_effective_risk_level(r)), r.skill_name))
        for r in ordered[:MAX_FLAGGED_LISTED]:
            ids = ", ".join(f.rule_id for f in r.findings)
            name = _md_code(r.skill_name, in_table=True)
            lines.append(f"| {name} | {_effective_risk_level(r)} | {r.risk_score:.0f} | {ids} |")
        omitted_flagged = len(ordered) - MAX_FLAGGED_LISTED
        if omitted_flagged > 0:
            lines.append(f"| ... and {omitted_flagged} more, not listed here | | | |")
        lines.append("")
    for r in errors[:MAX_ERRORS_LISTED]:
        lines.append(f"- Could not read {_md_code(r.skill_name)}: {r.error}")
    omitted_errors = len(errors) - MAX_ERRORS_LISTED
    if omitted_errors > 0:
        lines.append(f"- ... and {omitted_errors} more, not listed here")
    incomplete = [r for r in results if not r.scan_complete]
    for r in incomplete[:MAX_ERRORS_LISTED]:
        lines.append(f"- Scan of {_md_code(r.skill_name)} is incomplete: {r.scan_warning}")
    if len(incomplete) > MAX_ERRORS_LISTED:
        lines.append(f"- ... and {len(incomplete) - MAX_ERRORS_LISTED} more, not listed here")
    for m in missing[:MAX_ERRORS_LISTED]:
        lines.append(f"- Path does not exist: {_md_code(m)}")
    omitted_missing = len(missing) - MAX_ERRORS_LISTED
    if omitted_missing > 0:
        lines.append(f"- ... and {omitted_missing} more, not listed here")
    if unscanned:
        shown = _visible_unscanned(unscanned, workspace or Path("."))
        lines += ["Files not scanned:", ""]
        for name in shown:
            lines.append(f"- {_md_code(name)}")
        omitted = len(unscanned) - len(shown)
        if omitted > 0:
            lines.append(f"- ... and {omitted} more, not listed here")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _command_data(text: str) -> str:
    """Escape text for the message of a GitHub workflow command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _command_property(text: str) -> str:
    """Escape text for a property of a GitHub workflow command, such as file=."""
    return _command_data(text).replace(":", "%3A").replace(",", "%2C")


def console_report(
    results: list[SkillScanResult],
    missing: list[str],
    exit_code: int,
    unscanned: list[str] | None = None,
    sarif_file: str | None = None,
) -> str:
    """Plain text lines for the job log, with GitHub annotations for flagged files."""
    lines = []
    annotated = 0
    unread = 0
    # Annotate unreadable files first, then the worst flagged files, in the
    # order the summary lists them, so a bounded log never spends its slots on
    # the mildest findings.
    errors = sorted((r for r in results if r.risk_level == "ERROR"), key=lambda r: r.skill_name)
    for r in errors[:MAX_ERRORS_LISTED]:
        unread += 1
        lines.append(
            f"::error file={_command_property(r.skill_name)}::"
            f"SkillShield could not read this file: {_command_data(r.error)}"
        )
    flagged = sorted(
        (r for r in results if _is_flagged(r)),
        key=lambda r: (-_rank(_effective_risk_level(r)), r.skill_name),
    )
    for r in flagged[:MAX_FLAGGED_LISTED]:
        annotated += 1
        note = missing_source_note(r)
        level = _effective_risk_level(r)
        kind = "error" if exit_code == 1 and level in ("HIGH", "CRITICAL") else "warning"
        # The file name comes from the scanned tree, so a comma, a colon or a line break
        # in it must not end the property early or start a workflow command of its own.
        name = _command_property(r.skill_name)
        if not r.findings:
            msg = _command_data(note or "Flagged")
            lines.append(f"::{kind} file={name},line=1,title=SkillShield {level}::{msg}")
            continue
        for f in r.findings:
            msg = f"{f.rule_id} {f.name}"
            if note:
                msg = f"{msg}; {note}"
            line = f.line_numbers[0] if f.line_numbers else 1
            lines.append(
                f"::{kind} file={name},line={line},title=SkillShield {level}::"
                f"{_command_data(msg)}"
            )
    flagged_total = len(flagged)
    if flagged_total > annotated:
        lines.append(
            f"::warning::SkillShield flagged {flagged_total} file(s); the {annotated} worst "
            f"are annotated here and in the job summary, the other "
            f"{flagged_total - annotated} are counted only."
        )
    unread_total = len(errors)
    if unread_total > unread:
        lines.append(
            f"::warning::SkillShield could not read {unread_total} file(s); the first "
            f"{unread} are annotated here, the other {unread_total - unread} are counted only."
        )
    incomplete = [r for r in results if not r.scan_complete]
    for r in incomplete[:MAX_ERRORS_LISTED]:
        lines.append(
            f"::warning file={_command_property(r.skill_name)}::"
            f"SkillShield scan incomplete: {_command_data(r.scan_warning)}"
        )
    for m in missing[:MAX_ERRORS_LISTED]:
        lines.append(f"::error::SkillShield: path does not exist: {_command_data(m)}")
    if len(missing) > MAX_ERRORS_LISTED:
        lines.append(
            f"::warning::SkillShield: {len(missing)} paths do not exist; the first "
            f"{MAX_ERRORS_LISTED} are annotated here, the other "
            f"{len(missing) - MAX_ERRORS_LISTED} are counted only."
        )
    if unscanned:
        where = "the job summary and SARIF report" if sarif_file else "the job summary"
        lines.append(
            f"::warning::SkillShield skipped {len(unscanned)} file(s) it could not scan; "
            f"they are listed in {where}."
        )
    lines.append(
        f"SkillShield scanned {len(results)} file(s); highest risk level {highest_level(results)}."
    )
    return "\n".join(lines)


def _write(path: str | None, text: str, mode: str = "w") -> None:
    if path:
        with open(path, mode, encoding="utf-8") as fh:
            fh.write(text)


def read_settings(env: dict[str, str]) -> dict:
    """Read and check the settings from environment variables."""
    paths = [p.strip() for p in env.get("SKILLSHIELD_PATHS", ".").splitlines() if p.strip()]
    fail_on_raw = env.get("SKILLSHIELD_FAIL_ON", "high").strip().lower() or "high"
    if fail_on_raw not in FAIL_ON:
        raise SettingError(f"fail-on must be one of {', '.join(FAIL_ON)}; got {fail_on_raw!r}")
    sev_raw = env.get("SKILLSHIELD_MIN_SEVERITY", "info").strip().lower() or "info"
    if sev_raw not in SEVERITIES:
        raise SettingError(f"min-severity must be one of {', '.join(SEVERITIES)}; got {sev_raw!r}")
    workspace = env.get("SKILLSHIELD_WORKSPACE") or env.get("GITHUB_WORKSPACE") or os.getcwd()
    return {
        "paths": paths or ["."],
        "fail_on": FAIL_ON[fail_on_raw],
        "min_severity": SEVERITIES[sev_raw],
        "sarif_file": env.get("SKILLSHIELD_SARIF_FILE", "").strip() or None,
        "workspace": Path(workspace),
        "ignore_file": env.get("SKILLSHIELD_IGNORE_FILE", "").strip() or None,
    }


def run(env: dict[str, str]) -> int:
    """Run a scan with the given environment and return the exit code."""
    try:
        s = read_settings(env)
    except SettingError as e:
        print(f"::error::SkillShield: {e}")
        return 2

    from skillshield.ignore import IgnoreFileError, find_default, load

    ignore_path = s["ignore_file"]
    if ignore_path and not Path(ignore_path).is_absolute():
        ignore_path = s["workspace"] / ignore_path
    ignore_path = ignore_path or find_default(s["workspace"])
    try:
        ignore = load(ignore_path) if ignore_path else None
    except IgnoreFileError as e:
        print(f"::error::SkillShield: {e}")
        return 2

    results, missing, skipped = _scan_paths(s["paths"], s["workspace"], s["min_severity"])
    if ignore is not None:
        for r in results:
            ignore.apply(r, s["workspace"] / r.skill_name)
        ignore_name = _command_property(_display_path(ignore.path, s["workspace"]))
        for entry in ignore.stale_entries():
            print(
                f"::warning file={ignore_name},line={entry.line}"
                f"::This entry accepted nothing in this scan; remove it if it is no longer needed."
            )
    exit_code = decide(results, missing, s["fail_on"])

    if s["sarif_file"]:
        report = BatchScanReport(results=results, metadata={"unscanned": skipped})
        _write(s["sarif_file"], json.dumps(report_to_sarif(report), indent=2))

    print(console_report(results, missing, exit_code, skipped, s["sarif_file"]))
    accepted = sum(len(r.accepted) for r in results)
    if accepted:
        print(f"{accepted} finding(s) accepted in {ignore.path.name}.")
    _write(
        env.get("GITHUB_STEP_SUMMARY"),
        summary_markdown(results, missing, s["fail_on"], exit_code, skipped, s["workspace"]),
        "a",
    )

    flagged = sum(1 for r in results if _is_flagged(r))
    outputs = {
        "risk-level": highest_level(results),
        "scanned": str(len(results)),
        "flagged": str(flagged),
        "findings": str(sum(len(r.findings) for r in results)),
        "accepted": str(sum(len(r.accepted) for r in results)),
        "sarif-file": s["sarif_file"] or "",
        "exit-code": str(exit_code),
    }
    _write(env.get("GITHUB_OUTPUT"), "".join(f"{k}={v}\n" for k, v in outputs.items()), "a")
    return exit_code


def main() -> None:
    sys.exit(run(dict(os.environ)))


if __name__ == "__main__":
    main()
