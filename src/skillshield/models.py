"""Data models for skillshield scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from skillshield.rules import RULE_COMPILED_PYTHON, Rule, Severity
from skillshield.rules import _escape_control_characters as shown


@dataclass
class Finding:
    """A single security finding from a rule match."""

    rule: Rule
    snippets: list[str]
    line_numbers: list[int] = field(default_factory=list)
    # Set for a rule that rates each finding (Rule.severity_fn); otherwise the rule's own.
    rated_severity: Severity | None = None

    @property
    def rule_id(self) -> str:
        return self.rule.id

    @property
    def severity(self) -> Severity:
        return self.rated_severity or self.rule.severity

    @property
    def name(self) -> str:
        return self.rule.name

    def __repr__(self) -> str:
        return f"Finding({self.rule_id}, {self.severity.value}: {self.name})"


@dataclass
class SkillScanResult:
    """
    Scan result for a single skill file or text blob.

    Attributes:
        skill_name:    Name of the skill (filename or provided name)
        findings:      All security findings detected
        risk_score:    0-100 composite risk score
        risk_level:    CRITICAL / HIGH / MEDIUM / LOW / SAFE
        scan_time_ms:  Time taken to scan
        line_count:    Total lines in the skill
        char_count:    Total characters in the skill
        error:         Any error encountered during scanning
        agent:         Agent name when scanning installed skills
        file_path:     Resolved file path when scanning installed skills
        accepted:      Findings accepted in .skillshield-ignore, each with its reason.
                       They are left out of findings, risk_score and risk_level.
    """

    skill_name: str
    findings: list[Finding]
    risk_score: float
    risk_level: str
    scan_time_ms: float = 0.0
    line_count: int = 0
    char_count: int = 0
    error: str = ""
    agent: str = ""
    file_path: str = ""
    accepted: list[Any] = field(default_factory=list)

    # False when part of the content could not be inspected, such as a Base64 payload over the
    # size limit; scan_warning says what was left out. The risk level covers what was read.
    scan_complete: bool = True
    scan_warning: str = ""
    domains: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def is_safe(self) -> bool:
        return self.risk_level == "SAFE"

    @property
    def critical_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.CRITICAL]

    @property
    def high_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.HIGH]

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def summary_line(self) -> str:
        icon = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW",
            "SAFE": "SAFE",
        }.get(self.risk_level, "?")
        return (
            f"[{icon}] {self.skill_name} "
            f"(score={self.risk_score:.0f}/100, "
            f"{self.finding_count} finding(s))"
        )

    def __repr__(self) -> str:
        return (
            f"SkillScanResult({self.skill_name!r}, "
            f"{self.risk_level}, "
            f"score={self.risk_score:.0f}, "
            f"findings={self.finding_count})"
        )


def missing_source_note(result: SkillScanResult) -> str:
    """Say which compiled file in a result has no .py source beside it.

    The compiled check carries the note as the finding snippet, which the
    text and JSON output already print; the batch summary and SARIF need it
    spelled out separately.
    """
    for finding in result.findings:
        if finding.rule_id != RULE_COMPILED_PYTHON.id or not finding.snippets:
            continue
        if "(no matching " in finding.snippets[0]:
            return finding.snippets[0]
    return ""


@dataclass
class BatchScanReport:
    """
    Report for scanning multiple skills at once.

    Attributes:
        results:        Per-skill scan results
        total_scanned:  Total number of skills scanned
        safe_count:     Skills with no findings
        flagged_count:  Skills with at least one finding (unreadable files are not counted)
        critical_count: Skills with critical findings
        error_count:    Files that could not be read (risk level ERROR)
    """

    results: list[SkillScanResult]
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def total_scanned(self) -> int:
        return len(self.results)

    @property
    def safe_count(self) -> int:
        return sum(1 for r in self.results if r.is_safe)

    @property
    def flagged_count(self) -> int:
        return sum(1 for r in self.results if not r.is_safe and r.risk_level != "ERROR")

    @property
    def critical_count(self) -> int:
        return sum(1 for r in self.results if r.risk_level == "CRITICAL")

    @property
    def error_count(self) -> int:
        return sum(1 for r in self.results if r.risk_level == "ERROR")

    @property
    def flag_rate(self) -> float:
        """Share of the files that were read that got flagged; unreadable files are left out."""
        read = self.total_scanned - self.error_count
        return round(self.flagged_count / read, 4) if read else 0.0

    @property
    def critical_findings_total(self) -> list[Finding]:
        findings = []
        for r in self.results:
            findings.extend(r.critical_findings)
        return findings

    def summary(self) -> str:
        # File names and errors come from the scanned folder, so control characters in them
        # are shown escaped: printing the report never runs a terminal code.
        lines = [
            "",
            "=" * 64,
            "  SKILLSHIELD -- BATCH SCAN REPORT",
            "=" * 64,
            f"  Skills scanned:   {self.total_scanned}",
            f"  Safe:             {self.safe_count}",
            f"  Flagged:          {self.flagged_count}",
            f"  Critical:         {self.critical_count}",
            f"  Unreadable:       {self.error_count}",
            f"  Flag rate:        {self.flag_rate:.0%}",
            "-" * 64,
        ]
        by_level: dict[str, list[SkillScanResult]] = {}
        for r in self.results:
            by_level.setdefault(r.risk_level, []).append(r)

        for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if level in by_level:
                lines.append(f"  {level} RISK ({len(by_level[level])})")
                for r in by_level[level][:5]:
                    lines.append(f"    [{r.risk_score:.0f}] {shown(r.skill_name)}")
                    for f in r.findings[:2]:
                        lines.append(f"         -> {f.rule_id}: {f.name}")
                    note = missing_source_note(r)
                    if note:
                        lines.append(f"         -> {shown(note)}")
                if len(by_level.get(level, [])) > 5:
                    lines.append(f"    ... and {len(by_level[level]) - 5} more")

        # Every unreadable file is listed: each one is a file the scan could not vouch for.
        if "ERROR" in by_level:
            lines.append(f"  UNREADABLE ({len(by_level['ERROR'])})")
            for r in by_level["ERROR"]:
                lines.append(f"    {shown(r.skill_name)}: {shown(r.error)}")
                for f in r.findings[:2]:
                    lines.append(f"         -> {f.rule_id}: {f.name}")

        # A file whose content was not all inspected is named with what was left out.
        incomplete = [r for r in self.results if not r.scan_complete]
        if incomplete:
            lines.append(f"  INCOMPLETE ({len(incomplete)})")
            for r in incomplete:
                lines.append(f"    {shown(r.skill_name)}: {shown(r.scan_warning)}")

        # Files the walk refused to open are named too, so skipping is visible.
        unscanned = self.metadata.get("unscanned") or []
        if unscanned:
            lines.append(f"  UNSCANNED ({len(unscanned)})")
            for name in unscanned:
                lines.append(f"    {shown(name)}")

        lines += ["=" * 64, ""]
        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            f"BatchScanReport({self.total_scanned} skills, "
            f"{self.flagged_count} flagged, "
            f"{self.critical_count} critical)"
        )
