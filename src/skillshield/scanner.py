"""Core scanner engine for skillshield."""

from __future__ import annotations

import base64
import binascii
import importlib.util
import json
import os
import re
import sys
import time
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from skillshield.domains import extract_domains
from skillshield.mcp import ListingError, ToolListing, parse_listing
from skillshield.models import BatchScanReport, Finding, SkillScanResult
from skillshield.rules import (
    _FILLER_MIN_CHARS,
    ALL_RULES,
    RULE_COMPILED_PYTHON,
    RULE_FILLER_PADDING,
    Rule,
    Severity,
    _escape_control_characters,
    _text_without_filler,
    hidden_tag_match_details,
    hidden_tag_text_with_lines,
    html_comment_spans,
    property_name_words,
    walk_schema_property_names,
)

# Severity weights for risk score calculation
_SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
    Severity.INFO: 1,
}

# The level each finding severity sets as a floor. INFO stays informational.
_SEVERITY_LEVEL = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
}
_LEVEL_RANK = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Skill file extensions supported
SKILL_EXTENSIONS = {
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".rb",
    ".pl",
    ".applescript",
    ".mdc",
    ".md",
    ".txt",
    ".yaml",
    ".yml",
    ".json",
    ".py",
    ".js",
    ".ts",
    ".sh",
    ".bash",
    ".toml",
    ".xml",
    ".html",
}


def _is_shebang_script(path: Path) -> bool:
    if path.suffix:
        return False
    try:
        with path.open("rb") as stream:
            prefix = stream.read(512)
        return prefix.startswith(b"#!") and b"\0" not in prefix
    except OSError:
        return False


# Extensionless instruction files read by coding agents.
_AGENT_RULE_FILENAMES = {".cursorrules", ".windsurfrules", ".clinerules", ".roorules", ".rules"}


# SG-027 reads HTML comments where Markdown hides them: Markdown files and the agent rule
# files below. Text passed in directly is read when its name has no extension, as for
# stdin, --text and the Python API's default name.
_MARKDOWN_EXTENSIONS = {".md", ".mdc"}
_HTML_COMMENT_RULE_ID = "SG-027"
_INSIDE_HTML_COMMENT = "[inside an HTML comment]"


_UNNAMED_TEXT = {"skill", "my_skill"}


def _reads_html_comments(name: str) -> bool:
    p = Path(name)
    return (
        p.suffix.lower() in _MARKDOWN_EXTENSIONS
        or _is_agent_rule_file(p)
        # Text with no file of its own: stdin and --text ("<stdin>", "<inline>") and the
        # Python API's default name. A real extensionless file such as LICENSE is not read.
        or name.startswith("<")
        or name in _UNNAMED_TEXT
    )


def _in_spans(offset: int, spans: list[tuple[int, int]]) -> bool:
    index = bisect_right(spans, (offset, float("inf"))) - 1
    return index >= 0 and spans[index][0] <= offset < spans[index][1]


def _mark_snippets_in_comments(
    text: str, rule: Rule, snippets: list[str], spans: list[tuple[int, int]]
) -> list[str]:
    """Mark each snippet whose match sits inside an HTML comment.

    A pattern rule's snippets are its matches in order, so each one is placed by its own
    match offset. Other snippets are placed by their next occurrence after the one before,
    so a repeated snippet is checked where it repeats rather than at its first copy. A
    snippet that is not in the text as written is left unmarked.
    """
    if rule.pattern is not None:
        offsets = [m.start() for m in rule.pattern.finditer(text)]
        if len(offsets) == len(snippets):
            return [
                f"{_INSIDE_HTML_COMMENT} {s}" if _in_spans(o, spans) else s
                for s, o in zip(snippets, offsets)
            ]
    marked = []
    after: dict[str, int] = {}
    for snippet in snippets[:_MAX_SNIPPETS_LOCATED]:
        offset = text.find(snippet, after.get(snippet, 0)) if snippet else -1
        if offset >= 0:
            after[snippet] = offset + 1
        marked.append(f"{_INSIDE_HTML_COMMENT} {snippet}" if _in_spans(offset, spans) else snippet)
    return marked + snippets[_MAX_SNIPPETS_LOCATED:]


def _is_agent_rule_file(path: Path) -> bool:
    if path.name in _AGENT_RULE_FILENAMES or path.name.startswith(".roorules-"):
        return True
    return any(
        parent.name == ".clinerules"
        or (
            parent.parent.name == ".roo"
            and (parent.name == "rules" or parent.name.startswith("rules-"))
        )
        for parent in path.parents
    )


# Files that can hold an MCP tool listing. A .json file is always scanned; a .jsonl
# file only when it is a listing, since most .jsonl files are data.
LISTING_EXTENSIONS = {".json", ".jsonl"}


def decode_text(data: bytes, encoding: str = "utf-8") -> str:
    """Decode the bytes of a skill the same way for a file and for stdin."""
    text = data.decode(encoding, errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _read_text(path: Path, encoding: str = "utf-8") -> str:
    with path.open("rb") as source:
        data = source.read()
    return decode_text(data, encoding)


# Agent settings files that must be strict JSON (VS Code's mcp.json allows comments, so it
# is not listed). One that cannot be parsed is never reported as SAFE: SG-031 cannot read it.
_AGENT_SETTINGS_NAMES = {".mcp.json", "claude_desktop_config.json", "mcp_config.json"}
_AGENT_SETTINGS_IN_FOLDER = {
    (".claude", "settings.json"),
    (".claude", "settings.local.json"),
    (".cursor", "mcp.json"),
}


def _is_agent_settings_file(path: Path) -> bool:
    return path.name in _AGENT_SETTINGS_NAMES or (path.parent.name, path.name) in (
        _AGENT_SETTINGS_IN_FOLDER
    )


# How much of a .jsonl file is read to decide whether it is a tool listing.
_LISTING_PREFIX_BYTES = 64 * 1024


def _is_tool_listing_file(path: Path) -> bool:
    """Whether a .jsonl file is an MCP tool listing, readable or not.

    Only the first 64 KB is read, so a large data file is skipped without being
    read in full; scan_file reads a listing in full. A line cut off at the limit
    is left out.
    """
    if path.suffix.lower() != ".jsonl":
        return False
    try:
        with path.open("rb") as source:
            data = source.read(_LISTING_PREFIX_BYTES + 1)
    except OSError:
        return False
    if len(data) > _LISTING_PREFIX_BYTES:
        data = data[: data.rfind(b"\n", 0, _LISTING_PREFIX_BYTES) + 1]
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    try:
        return parse_listing(text, path.suffix) is not None
    except ListingError:
        return True


# Compiled Python that Python runs directly but a text scanner cannot read.
COMPILED_PYTHON_EXTENSIONS = {".pyc", ".pyo"}

# Directories that hold tooling or dependencies, never skills the repo ships.
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}

_LOCAL_ENV_NAMES = {"venv", ".venv"}


def _dir_is_skipped(directory: Path) -> bool:
    """Whether a directory is tooling rather than skill content.

    A venv name alone proves nothing: a skill can ship its own .venv/ to hide
    bytecode from the scanner. Only a directory that carries pyvenv.cfg next
    to its interpreter is a real local environment; anything else is scanned.
    """
    name = directory.name
    if name not in SKIP_DIRS:
        return False
    if name in _LOCAL_ENV_NAMES and not (directory / "pyvenv.cfg").is_file():
        return False
    return True


def _skipped_folder(path: Path, base: Path) -> Path | None:
    """The outermost tooling folder between base and path, or None.

    Only the folders below base count, so a folder the user names to scan is
    read even when its own name is in SKIP_DIRS.
    """
    current = base
    for part in path.relative_to(base).parts[:-1]:
        current = current / part
        if _dir_is_skipped(current):
            return current
    return None


def compiled_source_path(path: Path) -> Path:
    """The source file a .pyc or .pyo was compiled from.

    A file in __pycache__ keeps its source one level up with the interpreter
    tag in the name (tool.cpython-310.pyc -> tool.py), so the naming rule
    comes from importlib instead of a swapped suffix.
    """
    try:
        return Path(importlib.util.source_from_cache(str(path)))
    except (ValueError, NotImplementedError):
        # .pyo in __pycache__, or a name source_from_cache will not take.
        # Keep the interpreter tag out of the guessed source name:
        # tool.cpython-310.pyo -> tool.py, not tool.cpython-310.py.
        if path.parent.name == "__pycache__":
            module = path.stem.split(".", 1)[0]
            return path.parent.parent / f"{module}.py"
        return path.with_suffix(".py")


def _compute_risk_score(findings: list[Finding]) -> float:
    """Compute a 0-100 risk score from a list of findings."""
    if not findings:
        return 0.0
    raw = sum(_SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings)
    return min(100.0, round(raw, 2))


def _risk_level(score: float, findings: list[Finding]) -> str:
    """Derive risk level from score and findings."""
    if score >= 40:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "SAFE"
    # The score alone reports one HIGH finding as MEDIUM, so the worst single
    # finding is a floor. INFO findings stay informational.
    for finding in findings:
        floor = _SEVERITY_LEVEL.get(finding.severity)
        if floor and _LEVEL_RANK[floor] > _LEVEL_RANK[level]:
            level = floor
    return level


def _highest(*severities: Severity | None) -> Severity | None:
    """The most severe of the severities given, leaving out None."""
    given = [severity for severity in severities if severity is not None]
    return max(given, key=_SEVERITY_WEIGHTS.__getitem__) if given else None


def _at_most(severity: Severity | None, ceiling: Severity) -> Severity | None:
    """A rating, lowered to the rule's own severity when it is above it."""
    if severity is None:
        return None
    return min(severity, ceiling, key=_SEVERITY_WEIGHTS.__getitem__)


# The checks that shorten a match cut it at 80 characters and add "...".
_CUT_SHORT_LENGTH = 80 + len("...")


def _locate(lines: list[str], snippet: str) -> list[int]:
    """The lines that carry a snippet.

    A snippet that is cut short (it ends in "...") or that spans lines is not in any one line
    whole, so the lines holding the first 40 characters of its first line are used instead.
    """
    ends_in_dots = snippet.endswith("...") and len(snippet) > 3
    prefix = snippet[:-3] if ends_in_dots else snippet
    # A snippet of the length a cut one has can be a prefix of longer text, so every line that
    # starts like it counts, and a literal "..." in the text does not hide the others.
    if ends_in_dots and len(snippet) == _CUT_SHORT_LENGTH:
        return [i + 1 for i, line in enumerate(lines) if prefix in line]
    # Any other "..." may be the text itself: the snippet as it is comes first, so that dropping
    # it does not also find earlier lines that only share the prefix.
    exact = [i + 1 for i, line in enumerate(lines) if snippet in line]
    if exact:
        return exact
    if ends_in_dots:
        whole = [i + 1 for i, line in enumerate(lines) if prefix in line]
        if whole:
            return whole
    # A snippet that spans lines is found whole in the text, on the line where it starts, so
    # an earlier line that only shares its first line is not reported.
    if "\n" in snippet:
        text = "\n".join(lines)
        starts = []
        lineno, last, at = 1, 0, text.find(snippet)
        while at >= 0:
            lineno += text.count("\n", last, at)
            last = at
            starts.append(lineno)
            at = text.find(snippet, at + 1)
        if starts:
            return sorted(set(starts))
    # Otherwise (its line endings differ, say) it is found by its first non-blank line.
    first = next((part for part in snippet.splitlines() if part.strip()), snippet)
    return [i + 1 for i, line in enumerate(lines) if first[:40] in line]


# Locating a snippet reads every line, so only the first snippets of a finding are located:
# a skill that matches thousands of times cannot slow a scan down by the number of its matches.
_MAX_SNIPPETS_LOCATED = 50


def _remap_lines(numbers: set[int] | list[int], line_map: list[int]) -> set[int]:
    """Collapsed-text line numbers, put back onto the original file."""
    mapped: set[int] = set()
    last = len(line_map) - 1
    for number in numbers:
        if number < 1 or last < 1:
            continue
        original = line_map[number] if number <= last else line_map[last]
        if original >= 1:
            mapped.add(original)
    return mapped


def _remap_line(number: int, line_map: list[int] | None) -> int:
    """One collapsed-text line, put back onto the original file.

    An empty map means the text was not collapsed, and the number is already the file's.
    """
    if not line_map:
        return number
    mapped = _remap_lines([number], line_map)
    return min(mapped) if mapped else number


def _find_all_line_numbers(text: str, snippets: list[str]) -> list[int]:
    """The lines of every snippet of a finding, once each, in order."""
    lines = text.splitlines()
    found: set[int] = set()
    for snippet in snippets[:_MAX_SNIPPETS_LOCATED]:
        found.update(_locate(lines, snippet))
    return sorted(found)


def _pattern_line_numbers(text: str, pattern: re.Pattern[str]) -> list[int]:
    """Return the starting line of each regex match.

    A match that spans lines is reported on the line where it starts, and
    every match is reported. A line that contains several matches is listed
    once, in the order the matches appear.
    """
    line_numbers: list[int] = []
    seen: set[int] = set()
    lineno = 1
    last_start = 0
    for match in pattern.finditer(text):
        lineno += text.count("\n", last_start, match.start())
        last_start = match.start()
        if lineno not in seen:
            seen.add(lineno)
            line_numbers.append(lineno)
    return line_numbers


_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")
# Maximum size of one Base64 payload.
_MAX_BASE64_CHARS = 64 * 1024
# Maximum combined size of Base64 candidates processed in one scan.
# This prevents many individually valid payloads from exhausting CPU time.
_MAX_TOTAL_BASE64_CHARS = 1024 * 1024

_MIN_PRINTABLE_RATIO = 0.85


@dataclass
class _Base64Budget:
    total: int = 0
    payloads: dict[str, str | None] = field(default_factory=dict)


def _decode_base64_payloads(
    text: str,
    budget: _Base64Budget | None = None,
    *,
    reuse_cached: bool = False,
    line_map: list[int] | None = None,
) -> tuple[list[tuple[str, int]], str]:
    """Decode the Base64 runs in text that hold mostly printable UTF-8 text.

    Returns the decoded payloads with the line each one starts on, and a warning naming what was
    not decoded: a payload over the size limit, or the payloads after the total limit. The warning
    is empty when every payload was read, so a skipped payload is never silent. A line named in
    the warning is read through `line_map` when filler was collapsed, so it points at the original
    file. The line returned with a payload stays a line of `text`.
    """
    decoded_payloads: list[tuple[str, int]] = []
    skipped: list[str] = []
    oversized = 0
    if budget is None:
        budget = _Base64Budget()

    # Newline positions once, for the line of each payload.
    newline_positions = [i for i, char in enumerate(text) if char == "\n"]

    for match in _BASE64_RE.finditer(text):
        encoded = match.group(0)
        line_number = bisect_right(newline_positions, match.start()) + 1
        # The warning names the original file. The line stored with a payload stays in this
        # text; scan_text maps that one with the other findings.
        warning_line = _remap_line(line_number, line_map)

        if len(encoded) > _MAX_BASE64_CHARS:
            # Only the first oversized payload is described, so the warning stays short however
            # many there are; the rest are counted.
            if not oversized:
                skipped.append(
                    f"a Base64 payload of {len(encoded):,} characters on line {warning_line} is "
                    f"over the {_MAX_BASE64_CHARS:,}-character limit and was not decoded"
                )
            oversized += 1
            continue

        if reuse_cached and encoded in budget.payloads:
            cached = budget.payloads[encoded]
            if cached is not None:
                decoded_payloads.append((cached, line_number))
            continue

        # The total limit is checked before decoding another payload, so many payloads just
        # under the size limit cannot exhaust CPU time.
        if budget.total + len(encoded) > _MAX_TOTAL_BASE64_CHARS:
            skipped.append(
                f"Base64 decoding stopped at line {warning_line}, because the aggregate limit of "
                f"{_MAX_TOTAL_BASE64_CHARS:,} characters was reached; later payloads were not "
                "decoded"
            )
            break

        budget.total += len(encoded)
        budget.payloads[encoded] = None

        try:
            decoded_bytes = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
            # Invalid UTF-8 is still rejected; line endings are read as a file's are.
            decoded = decoded_bytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue

        if not decoded:
            continue

        printable_count = sum(char.isprintable() or char in "\r\n\t" for char in decoded)
        if printable_count / len(decoded) >= _MIN_PRINTABLE_RATIO:
            budget.payloads[encoded] = decoded
            decoded_payloads.append((decoded, line_number))

    if oversized > 1:
        skipped[0] += f" (and {oversized - 1:,} more over the limit)"
    return decoded_payloads, "; ".join(skipped)


_JSON_STRING_TOKEN_RE = re.compile(r'"(?:[^"\\\r\n]|\\.)*"')
_INVISIBLE_URL_SEPS = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
_DECODED_LINE_SEPS = dict.fromkeys(map(ord, '"\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029'), " ")
_MAX_LISTING_URL_TOKEN_CHARS = 8192
_MAX_LISTING_URL_DECODE_CHARS = 131_072
_LISTING_URL_DECODE_WARNING = (
    "an escaped string in the listing exceeded the domain-decoding size budget "
    "and was not fully inspected"
)


def _decode_escaped_json_urls_on_line(line: str, remaining_budget: int) -> tuple[str, int, bool]:
    if "\\" not in line:
        return line, remaining_budget, False

    truncated = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal remaining_budget, truncated
        raw = match.group(0)
        if "\\" not in raw:
            return raw
        if len(raw) > _MAX_LISTING_URL_TOKEN_CHARS or len(raw) > remaining_budget:
            truncated = True
            return raw
        remaining_budget -= len(raw)
        try:
            decoded = json.loads(raw)
        except ValueError:
            return raw
        if not isinstance(decoded, str):
            return raw
        cleaned = decoded.translate(_INVISIBLE_URL_SEPS).translate(_DECODED_LINE_SEPS)
        return f'"{cleaned}"'

    return _JSON_STRING_TOKEN_RE.sub(_replace, line), remaining_budget, truncated


def _append_warning(existing: str, extra: str) -> str:
    if not extra or extra in existing:
        return existing
    return f"{existing}; {extra}" if existing else extra


def _extract_listing_domains(text: str, listing: ToolListing | None):
    if listing is None or "\\" not in text:
        return extract_domains(text), ""
    remaining_budget = _MAX_LISTING_URL_DECODE_CHARS
    truncated = False
    decoded_lines: list[str] = []
    for line in text.split("\n"):
        decoded_line, remaining_budget, line_truncated = _decode_escaped_json_urls_on_line(
            line, remaining_budget
        )
        decoded_lines.append(decoded_line)
        truncated = truncated or line_truncated
    warning = _LISTING_URL_DECODE_WARNING if truncated else ""
    return extract_domains("\n".join(decoded_lines)), warning


class SkillScanner:
    """
    Scan AI agent skills for security vulnerabilities.

    Supports Claude SKILL.md, CLAUDE.md, AGENTS.md, OpenCode skills,
    Codex plugins, MCP tool definitions, and any text/YAML/JSON/Python.

    Example:
        scanner = SkillScanner()

        # Scan a single skill file
        result = scanner.scan_file("SKILL.md")
        print(result.summary_line())
        print(f"Risk: {result.risk_level}, Score: {result.risk_score}/100")

        # Scan text directly
        result = scanner.scan_text(skill_content, name="my_skill")

        # Scan an entire directory of skills
        report = scanner.scan_directory("./skills/")
        print(report.summary())
        print(f"Flag rate: {report.flag_rate:.0%}")
    """

    def __init__(
        self,
        rules: list[Rule] | None = None,
        min_severity: Severity = Severity.INFO,
        verbose: bool = False,
    ) -> None:
        """
        Args:
            rules:        Custom rule set (defaults to ALL_RULES)
            min_severity: Minimum severity to report (default: INFO = all)
            verbose:      Print scan progress
        """
        self.rules = ALL_RULES if rules is None else rules
        self.min_severity = min_severity
        self.verbose = verbose
        self._severity_order = list(Severity)

    def scan_text(
        self,
        text: str,
        name: str = "skill",
        listing: ToolListing | None = None,
        *,
        _base64_budget: _Base64Budget | None = None,
        _reads_comments: bool | None = None,
    ) -> SkillScanResult:
        """
        Scan a skill provided as plain text.

        Args:
            text:    The skill content (SKILL.md, YAML, Python, etc.)
            name:    Identifier for this skill in the report
            listing: The text parsed as an MCP tool listing, for rules that read one

        Returns:
            SkillScanResult with all findings and risk score
        """
        t0 = time.time()
        findings: list[Finding] = []

        # Filler padding (SG-028) is a megabyte or more of one to three characters repeated.
        # Collapse it before every other text rule, which would otherwise read each of those
        # characters, and put their line numbers back onto the original file. The padding
        # rule itself still reads the original, so its own line is the line the run starts on.
        # A scan that runs only SG-028, or only listing rules, does not build that copy.
        # Other text rules still collapse when SG-028 itself was left out of the set.
        body = text
        line_map: list[int] = []
        if len(text) >= _FILLER_MIN_CHARS and any(
            rule.listing_fn is None and rule.id != RULE_FILLER_PADDING.id for rule in self.rules
        ):
            body, line_map = _text_without_filler(text)

        # Text hidden in Unicode tag characters is read with every rule too, and the finding
        # says it was hidden. Each character of it knows the line it came from, taken from the
        # text itself: a line number is never read back from a snippet, which the skill wrote.
        hidden, hidden_owners = hidden_tag_text_with_lines(body)
        # Base64 text payloads are decoded once and read with every rule but SG-008, which would
        # only flag the encoding again. A match in decoded text joins that rule's one finding,
        # with the line the payload sits on, so an encoded copy adds a snippet, not a second score.
        # Decoding runs whenever SG-008 is in the rule set, even below the reporting severity.
        reuse_cached = _base64_budget is not None
        budget = _base64_budget if _base64_budget is not None else _Base64Budget()
        if any(rule.id == "SG-008" for rule in self.rules):
            decoded, scan_warning = _decode_base64_payloads(
                body, budget, reuse_cached=reuse_cached, line_map=line_map
            )
        else:
            decoded, scan_warning = [], ""

        # A finding whose match sits inside an HTML comment says so, where Markdown hides it.
        # scan_file decides from the path; text passed in directly is judged by its name.
        comments = _reads_html_comments(name) if _reads_comments is None else _reads_comments
        comment_spans = html_comment_spans(text) if comments and "<!--" in text else []

        for rule in self.rules:
            if self._below_min_severity(rule.severity):
                continue
            # Other rules read the collapsed text. This rule reads the original run.
            subject = text if line_map and rule.id == RULE_FILLER_PADDING.id else body

            if rule.id == _HTML_COMMENT_RULE_ID and not comments:
                continue
            try:
                snippets = rule.match(subject)
            except Exception:
                snippets = []
            try:
                found_hidden = rule.match(hidden) if hidden else []
            except Exception:
                found_hidden = []
            try:
                hits = rule.match_listing(listing) if listing is not None else []
            except Exception:
                hits = []
            found_decoded: list[tuple[str, int]] = []
            matched_payloads: list[str] = []
            # SG-027 reads comments a renderer hides in the file itself, not in decoded text.
            if rule.id not in ("SG-008", _HTML_COMMENT_RULE_ID):
                for payload, payload_line in decoded:
                    try:
                        found = rule.match(payload)
                    except Exception:
                        found = []
                    found_decoded.extend((snippet, payload_line) for snippet in found)
                    if found:
                        matched_payloads.append(payload)
            if not snippets and not found_hidden and not found_decoded and not hits:
                continue
            # Pattern hits can span lines or repeat, so a pattern rule reports the line of each
            # match offset. Other check_fn rules return plain strings, so their snippets are located.
            if rule.id == "SG-008":
                # These snippets are generated from invisible text and can share a visible prefix
                # with unrelated source lines. Use their captured source locations instead.
                unicode_matches = hidden_tag_match_details(subject)
                generated = {snippet for _, snippet in unicode_matches}
                searchable = [snippet for snippet in snippets if snippet not in generated]
                line_numbers = set(_find_all_line_numbers(subject, searchable))
                line_numbers.update(lineno for lineno, _ in unicode_matches)
            elif not snippets:
                line_numbers = set()
            elif rule.line_fn is not None:
                try:
                    line_numbers = set(rule.line_fn(subject))
                except Exception:
                    line_numbers = set(_find_all_line_numbers(subject, snippets))
            elif rule.pattern is not None:
                line_numbers = set(_pattern_line_numbers(subject, rule.pattern))
            else:
                line_numbers = set(_find_all_line_numbers(subject, snippets))
            if line_map and subject is not text:
                line_numbers = _remap_lines(line_numbers, line_map)
            # A match in the hidden text reports the lines whose characters it is made of.
            for match in found_hidden:
                start = hidden.find(match)
                owners = hidden_owners[start : start + len(match)] if start >= 0 else []
                chosen = owners or hidden_owners
                if line_map:
                    chosen = _remap_lines(chosen, line_map)
                line_numbers.update(chosen)
            # A match in decoded Base64 reports the line the payload is on.
            if line_map:
                line_numbers.update(
                    _remap_lines((payload_line for _, payload_line in found_decoded), line_map)
                )
            else:
                line_numbers.update(payload_line for _, payload_line in found_decoded)
            # A listing finding reports the line where its tool starts.
            line_numbers.update(tool.line for tool, _ in hits)
            line_numbers = sorted(n for n in line_numbers if n >= 1)
            # A rule that rates each finding does so by the text that matched, never by a
            # snippet, which the skill wrote.
            # If it cannot, the finding keeps the rule's own severity.
            rated = None
            if rule.severity_fn is not None:
                matched = ([subject] if snippets else []) + ([hidden] if found_hidden else [])
                try:
                    rated = _at_most(
                        _highest(*(rule.severity_fn(part) for part in matched + matched_payloads)),
                        rule.severity,
                    )
                except Exception:
                    rated = None
            if hits and rule.listing_severity_fn is not None and listing is not None:
                try:
                    rated = _at_most(
                        _highest(rated, rule.listing_severity_fn(listing)), rule.severity
                    )
                except Exception:
                    pass

            if comment_spans and rule.id != _HTML_COMMENT_RULE_ID:
                snippets = _mark_snippets_in_comments(text, rule, snippets, comment_spans)
            snippets = snippets + [f"[hidden in Unicode tag characters] {s}" for s in found_hidden]
            snippets += [f"[decoded base64] {snippet}" for snippet, _ in found_decoded]
            snippets += [snippet for _, snippet in hits]
            findings.append(
                Finding(
                    rule=rule, snippets=snippets, line_numbers=line_numbers, rated_severity=rated
                )
            )

        domains, domain_warning = _extract_listing_domains(text, listing)
        scan_warning = _append_warning(scan_warning, domain_warning)

        if listing is not None:
            # JSON strings have already been decoded by the listing parser. Scan each
            # string on its own so neighbouring fields cannot combine into an instruction.
            # Every text rule, so a rule added later reads these fields too; listing
            # rules (listing_fn) already read the parsed tools. Instructions, prompts
            # and resources are scanned the same way, and the finding names that place.
            text_rules = [r for r in self.rules if r.listing_fn is None]
            # Fields are scanned without the threshold, so a field rated below it still adds
            # its evidence to the tool's finding, and the threshold is applied to the merged
            # findings at the end. Rules that cannot reach it are left out, as the raw scan
            # leaves them out, except SG-008: it decodes Base64 for the other rules, so it
            # stays in, and its own findings are dropped by the threshold at the end.
            field_rules = [
                r
                for r in text_rules
                if r.id == "SG-008" or not self._below_min_severity(r.severity)
            ]
            field_scanner = SkillScanner(rules=field_rules)
            # JSON escapes can hide a Base64 run from the raw scan. Share its budget
            # and reuse decoded candidates, so fields neither reset the limit nor
            # decode ordinary raw payloads a second time.
            by_rule = {finding.rule_id: finding for finding in findings}
            # The same text in many fields (a repeated enum value) is scanned once.
            field_results: dict[str, SkillScanResult] = {}
            schema_walks: dict[int, bool] = {}

            def _schema_names(tool):
                found, complete = walk_schema_property_names(tool.input_schema)
                schema_walks[id(tool)] = complete
                return found

            surfaces: list[tuple[str, int, list]] = [
                (
                    f"tool {tool.name!r}",
                    tool.line,
                    # Property names reach the model too, so the text rules read them,
                    # split into words ("ignore_previous_instructions" as a sentence).
                    [
                        tool.name,
                        tool.description,
                        tool.input_schema,
                        # The decoded name as written too, so a name in a script the
                        # splitter does not keep (Chinese, say) still reaches the rules.
                        [text for n in names for text in (n, property_name_words(n))],
                    ],
                )
                for tool, names in (
                    (tool, [n for n, _ in _schema_names(tool)]) for tool in listing.tools
                )
            ]
            if any(not complete for complete in schema_walks.values()):
                scan_warning = _append_warning(
                    scan_warning,
                    "an MCP tool's input schema was too large to read in full; "
                    "property names past the limit were not checked",
                )
            surfaces.extend((entry.label, entry.line, entry.values) for entry in listing.entries)
            for label, line, values in surfaces:
                tool_hits: dict[str, tuple[Rule, list[str]]] = {}
                tool_rated: dict[str, Severity | None] = {}
                pending = list(values)
                while pending:
                    value = pending.pop()
                    if isinstance(value, dict):
                        pending.extend(value.values())
                    elif isinstance(value, list):
                        pending.extend(value)
                    elif isinstance(value, str):
                        # These invisible separators can split words after JSON decoding.
                        readable = value.translate(
                            dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
                        )
                        field_result = field_results.get(readable)
                        if field_result is None:
                            field_result = field_scanner.scan_text(
                                readable, _base64_budget=budget, _reads_comments=comments
                            )
                            field_results[readable] = field_result
                        if not field_result.scan_complete:
                            scan_warning = _append_warning(scan_warning, field_result.scan_warning)
                        for hit in field_result.findings:
                            _, snippets = tool_hits.setdefault(hit.rule_id, (hit.rule, []))
                            snippets.extend(s for s in hit.snippets if s not in snippets)
                            if hit.rule.severity_fn is not None:
                                # A field whose rating failed keeps the rule's own severity.
                                tool_rated[hit.rule_id] = _highest(
                                    tool_rated.get(hit.rule_id), hit.severity
                                )
                for rule_id, (rule, snippets) in tool_hits.items():
                    finding = by_rule.get(rule_id)
                    found_before = finding is not None
                    if finding is None:
                        finding = Finding(rule=rule, snippets=[], line_numbers=[])
                        findings.append(finding)
                        by_rule[rule_id] = finding
                    if rule_id in tool_rated:
                        # Only a finding that was already there brings its own severity.
                        finding.rated_severity = _highest(
                            finding.severity if found_before else None, tool_rated[rule_id]
                        )
                    # Prefer the labelled version of evidence also found in raw JSON.
                    finding.snippets = [s for s in finding.snippets if s not in snippets]
                    finding.snippets.extend(f"[{label}] {s}" for s in snippets)
                    finding.line_numbers = sorted(set(finding.line_numbers) | {line})

        # A rated finding can fall below the severity asked for, though its rule does not.
        findings = [f for f in findings if not self._below_min_severity(f.severity)]
        score = _compute_risk_score(findings)
        level = _risk_level(score, findings)

        return SkillScanResult(
            skill_name=name,
            findings=findings,
            risk_score=score,
            risk_level=level,
            scan_time_ms=round((time.time() - t0) * 1000, 2),
            line_count=text.count("\n") + 1,
            char_count=len(text),
            scan_complete=not scan_warning,
            scan_warning=scan_warning,
            domains=domains,
        )

    def scan_file(self, path: str | Path, encoding: str = "utf-8") -> SkillScanResult:
        """
        Scan a skill file.

        Args:
            path:     Path to the skill file
            encoding: File encoding (default utf-8)

        Returns:
            SkillScanResult
        """
        p = Path(path)
        if p.suffix.lower() in COMPILED_PYTHON_EXTENSIONS:
            return self._scan_compiled_file(p)
        self._log(f"  Scanning {p.name}...")
        try:
            text = _read_text(p, encoding)
        except Exception as e:
            return SkillScanResult(
                skill_name=p.name,
                findings=[],
                risk_score=0.0,
                risk_level="ERROR",
                error=str(e),
            )
        listing = None
        broken = ""
        if p.suffix.lower() in LISTING_EXTENSIONS:
            try:
                listing = parse_listing(text, p.suffix, p.name)
            except ListingError as e:
                broken = f"malformed MCP tool listing: {e}"
        if not broken and _is_agent_settings_file(p):
            try:
                json.loads(text)
            except (ValueError, RecursionError) as e:
                broken = f"malformed agent settings file: {e}"
        result = self.scan_text(
            text,
            name=p.name,
            listing=listing,
            _reads_comments=p.suffix.lower() in _MARKDOWN_EXTENSIONS or _is_agent_rule_file(p),
        )
        if broken:
            # The text rules still ran, so their findings stay with the file, but a listing
            # that cannot be read is never reported as SAFE.
            result.risk_level = "ERROR"
            result.error = broken
        return result

    def _scan_compiled_file(self, path: Path, base: Path | None = None) -> SkillScanResult:
        """Report a compiled Python file as a HIGH finding.

        Bytecode is not reviewable and Python runs it directly, so a skill that
        ships a .pyc/.pyo is treated as a payload carrier rather than skipped.
        """
        name = path.relative_to(base).as_posix() if base is not None else path.name
        self._log(f"  Scanning {name} (compiled)...")
        try:
            with path.open("rb") as compiled:
                compiled.read(1)
        except OSError as exc:
            # An unreadable path is an error, not a finding: CI reserves exit
            # code 2 for a file it could not read at all.
            return SkillScanResult(
                skill_name=name,
                findings=[],
                risk_score=0.0,
                risk_level="ERROR",
                error=str(exc),
            )
        snippet = name
        source = compiled_source_path(path)
        if not source.is_file():
            snippet = f"{name} (no matching {source.name}; ship the source instead)"
        findings: list[Finding] = []
        configured_rule = next(
            (rule for rule in self.rules if rule.id == RULE_COMPILED_PYTHON.id), None
        )
        if configured_rule is not None and not self._below_min_severity(configured_rule.severity):
            findings.append(Finding(rule=configured_rule, snippets=[snippet], line_numbers=[1]))
        score = _compute_risk_score(findings)
        return SkillScanResult(
            skill_name=name,
            findings=findings,
            risk_score=score,
            risk_level=_risk_level(score, findings),
            scan_time_ms=0.0,
            line_count=0,
            char_count=0,
        )

    def scan_directory(
        self,
        directory: str | Path,
        extensions: set[str] | None = None,
        recursive: bool = True,
        on_progress: Callable[[str, int, int], None] | None = None,
    ) -> BatchScanReport:
        """
        Scan all skill files in a directory.

        Args:
            directory:   Directory containing skill files
            extensions:  File extensions to scan (default: common skill types)
            recursive:   Scan subdirectories (default: True)
            on_progress: Optional callback(name, done, total)

        Returns:
            BatchScanReport with all results
        """
        exts = extensions or SKILL_EXTENSIONS
        base = Path(directory)
        walk_errors: list[tuple[Path, OSError]] = []

        def record_walk_error(error: OSError) -> None:
            """Keep an unreadable directory visible instead of silently skipping it."""
            walk_errors.append((Path(error.filename) if error.filename else base, error))

        all_files: list[Path] = []
        for root, _directories, filenames in os.walk(base, topdown=True, onerror=record_walk_error):
            # Regular files only, symlinks to one included: a named pipe or device in a
            # skill folder would block the scan when opened.
            all_files.extend(
                path for path in (Path(root, name) for name in filenames) if path.is_file()
            )
            if not recursive:
                break
        all_files.sort()
        # Tooling folders (.git, node_modules, a real venv...) are skipped, as in
        # the GitHub Action, and each is listed once under unscanned rather than
        # every file in it. Compiled Python inside them is still collected below.
        skipped_folders = {f: _skipped_folder(f, base) for f in all_files}
        paths = [
            p
            for p in all_files
            if skipped_folders[p] is None
            and (
                p.suffix.lower() in exts
                or _is_agent_rule_file(p)
                or _is_tool_listing_file(p)
                or (extensions is None and _is_shebang_script(p))
            )
        ]
        selected_paths = set(paths)
        # A compiled file selected above already reaches
        # scan_file, which dispatches to the compiled check; collecting it
        # here as well would report the same file twice. Compiled Python is
        # never filtered by directory name: a submitted skill can hide
        # bytecode inside any directory, including a real local environment.
        compiled = [
            p
            for p in all_files
            if p.suffix.lower() in COMPILED_PYTHON_EXTENSIONS and p not in selected_paths
        ]

        selected = set(paths) | set(compiled)
        unscanned = [
            path.relative_to(base).as_posix()
            for path in all_files
            if path not in selected and skipped_folders[path] is None
        ]
        unscanned += sorted(
            {
                folder.relative_to(base).as_posix() + "/"
                for path, folder in skipped_folders.items()
                if folder is not None and path not in selected
            }
        )
        self._log(
            f"  Found {len(paths)} skill files and {len(compiled)} compiled files in {directory}"
        )
        results: list[SkillScanResult] = []
        total = len(paths) + len(compiled)

        for i, path in enumerate(paths):
            name = path.relative_to(base).as_posix()
            on_progress and on_progress(name, i + 1, total)
            result = self.scan_file(path)
            result.skill_name = name
            results.append(result)

        for i, path in enumerate(compiled, start=len(paths)):
            name = path.relative_to(base).as_posix()
            on_progress and on_progress(name, i + 1, total)
            results.append(self._scan_compiled_file(path, base))

        for path, error in walk_errors:
            try:
                name = path.relative_to(base).as_posix()
            except ValueError:
                name = str(path)
            unscanned.append(name)
            results.append(
                SkillScanResult(
                    skill_name=name,
                    findings=[],
                    risk_score=0.0,
                    risk_level="ERROR",
                    error=str(error),
                )
            )

        metadata = {"unscanned": sorted(unscanned)} if unscanned else {}
        return BatchScanReport(results=results, metadata=metadata)

    def scan_texts(
        self,
        skills: dict[str, str],
        on_progress: Callable[[str, int, int], None] | None = None,
    ) -> BatchScanReport:
        """
        Scan multiple skills provided as {name: text} dict.

        Args:
            skills:      Dict of {skill_name: skill_content}
            on_progress: Optional callback(name, done, total)

        Returns:
            BatchScanReport
        """
        names = list(skills.keys())
        results: list[SkillScanResult] = []
        for i, name in enumerate(names):
            on_progress and on_progress(name, i + 1, len(names))
            self._log(f"  Scanning {name} ({i + 1}/{len(names)})...")
            results.append(self.scan_text(skills[name], name=name))
        return BatchScanReport(results=results)

    def _below_min_severity(self, severity: Severity) -> bool:
        order = {s: i for i, s in enumerate(self._severity_order)}
        return order.get(severity, 99) > order.get(self.min_severity, 0)

    def _log(self, msg: str) -> None:
        if self.verbose:
            # Progress lines name the files being scanned, so they are escaped like a report.
            print(_escape_control_characters(msg), file=sys.stderr)
