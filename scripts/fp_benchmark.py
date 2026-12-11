"""Experimental, local-only measurement core; no corpus acquisition or publication."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from skillshield.rules import Severity
from skillshield.scanner import SkillScanner

SEVERITIES = tuple(s.value for s in Severity)
Label = Literal["negative", "risk", "uncertain"]
Verdict = Literal["false_positive", "valid", "unresolved"]
MAX_FILE_BYTES = 256 * 1024
MAX_FILES = 128
MAX_TOTAL_BYTES = 1024 * 1024


@dataclass(frozen=True)
class Review:
    verdict: Verdict
    rationale: str

    def __post_init__(self):
        if (
            self.verdict not in ("false_positive", "valid", "unresolved")
            or not self.rationale.strip()
        ):
            raise ValueError("Invalid adjudication")


@dataclass(frozen=True)
class Alert:
    path: str
    rule_id: str
    severity: str
    lines: tuple[int, ...]
    review: Review

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError("Unknown finding severity")
        if not self.path or not self.rule_id:
            raise ValueError("Finding identity required")

    @property
    def key(self):
        return self.path, self.rule_id


@dataclass(frozen=True)
class Observation:
    skill_id: str
    label: Label
    rationale: str
    files: tuple[tuple[str, str], ...] = ()
    alerts: tuple[Alert, ...] = ()
    errors: tuple[str, ...] = ()
    incomplete: tuple[str, ...] = ()
    excluded: str = ""

    def __post_init__(self):
        if not self.skill_id or self.label not in ("negative", "risk", "uncertain"):
            raise ValueError("Invalid skill identity or label")
        if not self.rationale.strip():
            raise ValueError("Independent review rationale required")
        if self.excluded and (self.files or self.alerts or self.errors or self.incomplete):
            raise ValueError("Excluded skills must not carry scan results")
        if len({a.key for a in self.alerts}) != len(self.alerts):
            raise ValueError("Duplicate file/rule adjudication")
        if not self.excluded and not self.files and not self.errors:
            raise ValueError("Missing scan evidence")
        if self.label == "negative" and any(a.review.verdict == "valid" for a in self.alerts):
            raise ValueError("Negative label contradicts a valid risk finding")


def inventory(root: Path) -> tuple[tuple[str, str], ...]:
    """Bounded inventory for isolated, static local fixtures; reject links and special files."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError("A real skill directory is required")
    if not (root / "SKILL.md").is_file() or (root / "SKILL.md").is_symlink():
        raise ValueError("A regular SKILL.md is required")
    files = []
    total = 0

    def fail(error):
        raise error

    for directory, dirs, names in os.walk(root, followlinks=False, onerror=fail):
        for name in sorted(dirs + names):
            path = Path(directory) / name
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                if (path / "SKILL.md").exists():
                    raise ValueError("Nested skill root")
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Links and special files are not allowed")
            total += info.st_size
            if len(files) >= MAX_FILES or info.st_size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                raise ValueError("Fixture size limit exceeded")
            data = path.read_bytes()
            if len(data) != info.st_size:
                raise ValueError("Fixture changed during inventory")
            files.append((path.relative_to(root).as_posix(), hashlib.sha256(data).hexdigest()))
    return tuple(sorted(files))


def scan_skill(
    root: Path,
    skill_id: str,
    label: Label,
    rationale: str,
    reviews: dict[tuple[str, str], Review],
) -> Observation:
    """Scan once using upstream's public Python API, without suppressions.

    Batch CLI JSON omits line locations; the public result objects retain them.
    The adjudication unit is an entire file/rule finding, including all its matches.
    Mixed or uncertain matches must remain unresolved.
    """
    before = ()
    try:
        before = inventory(root)
        batch = SkillScanner(min_severity=Severity.INFO).scan_directory(root)
        after = inventory(root)
    except OSError as exc:
        # Keep failed attempts in the report without leaking absolute paths.
        return Observation(
            skill_id,
            label,
            rationale,
            before,
            errors=(f"{type(exc).__name__} during inventory or scan",),
        )
    if after != before:
        raise ValueError("Fixture changed during scan")
    errors = []
    incomplete = set(batch.metadata.get("unscanned", []))
    alerts = []
    seen = set()
    for result in batch.results:
        if result.risk_level == "ERROR" or result.error:
            errors.append(result.skill_name)
        if not result.scan_complete:
            incomplete.add(result.skill_name)
        if result.accepted:
            raise ValueError("Suppressed findings are forbidden")
        seen.add(result.skill_name)
        for finding in result.findings:
            key = result.skill_name, finding.rule_id
            alerts.append(
                Alert(
                    *key,
                    finding.severity.value,
                    tuple(sorted(set(finding.line_numbers))),
                    reviews.get(key, Review("unresolved", "Not adjudicated")),
                )
            )
    incomplete.update(path for path, _ in before if path not in seen)
    unverified = set(errors) | incomplete
    missing_reviews = set(reviews) - {a.key for a in alerts}
    if any(path not in unverified for path, _ in missing_reviews):
        raise ValueError("Adjudication refers to absent finding")
    if not batch.results:
        errors.append("No scan results")
    return Observation(
        skill_id,
        label,
        rationale,
        before,
        tuple(sorted(alerts, key=lambda a: a.key)),
        tuple(sorted(set(errors))),
        tuple(sorted(incomplete)),
    )


def rate(numerator: int, denominator: int) -> dict:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "rate": numerator / denominator if denominator else None,
    }


def summarize(observations: list[Observation]) -> dict:
    """Use distinct skills as units; do not infer ground truth from scanner output."""
    rows = sorted(observations, key=lambda o: o.skill_id)
    if len({o.skill_id for o in rows}) != len(rows):
        raise ValueError("Duplicate skill identity")
    attempted = [o for o in rows if not o.excluded]
    successful = [o for o in attempted if not o.errors]
    complete = [o for o in successful if not o.incomplete]
    negatives = [
        o
        for o in complete
        if o.label == "negative" and all(a.review.verdict == "false_positive" for a in o.alerts)
    ]
    flagged = [o for o in successful if o.alerts]
    by_rule = {}
    for rule in sorted({a.rule_id for o in successful for a in o.alerts}):
        by_rule[rule] = {
            "skills": sum(any(a.rule_id == rule for a in o.alerts) for o in successful),
            "finding_groups": sum(a.rule_id == rule for o in successful for a in o.alerts),
        }
    thresholds = {}
    for index, severity in enumerate(SEVERITIES):
        at_or_above = set(SEVERITIES[: index + 1])
        thresholds[severity] = {
            "exact_severity_skills": sum(
                any(a.severity == severity for a in o.alerts) for o in successful
            ),
            "alert_rate": rate(
                sum(any(a.severity in at_or_above for a in o.alerts) for o in successful),
                len(successful),
            ),
            "false_positive_rate": rate(
                sum(
                    any(
                        a.severity in at_or_above and a.review.verdict == "false_positive"
                        for a in o.alerts
                    )
                    for o in negatives
                ),
                len(negatives),
            ),
        }
    return {
        "schema_version": 1,
        "scope": "synthetic-only; observed static findings; no population inference",
        "counts": {
            "candidates": len(rows),
            "attempted": len(attempted),
            "failed": len(attempted) - len(successful),
            "successful": len(successful),
            "incomplete": sum(bool(o.incomplete) for o in attempted),
            "complete_successful": len(complete),
            "excluded": len(rows) - len(attempted),
            "eligible_negatives": len(negatives),
        },
        "alert_rate": rate(len(flagged), len(successful)),
        "complete_alert_rate": rate(sum(bool(o.alerts) for o in complete), len(complete)),
        "negative_exclusions": {
            o.skill_id: (
                "excluded"
                if o.excluded
                else (
                    "failed"
                    if o.errors
                    else "incomplete" if o.incomplete else "unresolved_adjudication"
                )
            )
            for o in rows
            if o.label == "negative" and o not in negatives
        },
        "labels": {
            label: sum(o.label == label for o in rows)
            for label in ("negative", "risk", "uncertain")
        },
        "thresholds": thresholds,
        "by_rule": by_rule,
        "skills": [
            {
                "skill_id": o.skill_id,
                "label": o.label,
                "rationale": o.rationale,
                "excluded": o.excluded,
                "files": dict(sorted(o.files)),
                "errors": sorted(o.errors),
                "incomplete": sorted(o.incomplete),
                "alerts": [
                    {
                        "path": a.path,
                        "rule_id": a.rule_id,
                        "severity": a.severity,
                        "lines": sorted(set(a.lines)),
                        "verdict": a.review.verdict,
                        "rationale": a.review.rationale,
                    }
                    for a in sorted(o.alerts, key=lambda a: a.key)
                ],
            }
            for o in rows
        ],
    }


def normalized_bytes(report: dict) -> bytes:
    """Stable UTF-8 bytes; exclude timing, snippets and absolute paths."""
    return (
        json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + "\n"
    ).encode("utf-8")
