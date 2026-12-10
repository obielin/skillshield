"""Core scanner engine for skillshield."""

from __future__ import annotations

import base64
import binascii
import importlib.util
import os
import re
import sys
import time
import unicodedata
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from skillshield.mcp import ListingError, ToolListing, parse_listing
from skillshield.models import BatchScanReport, Finding, SkillScanResult
from skillshield.rules import (
    _COMMENT_SNIPPET_LIMIT,
    _FILLER_MIN_CHARS,
    ALL_RULES,
    RULE_COMPILED_PYTHON,
    RULE_FILLER_PADDING,
    Rule,
    Severity,
    _check_hidden_html_comments,
    _escape_control_characters,
    _is_hidden_comment_body,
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
    text: str,
    rule: Rule,
    snippets: list[str],
    spans: list[tuple[int, int]],
    located: list[tuple[int, int] | None] | None = None,
) -> list[str]:
    """Mark each snippet whose match sits inside an HTML comment.

    A pattern rule's snippets are its matches in order, so each one is placed by its own
    match offset. Other snippets are placed by their next occurrence after the one before,
    so a repeated snippet is checked where it repeats rather than at its first copy. A
    snippet that is not in the text as written is left unmarked. A snippet recovered from a
    normalised view carries its own span in `located`, so it is placed where it was found.
    """
    if located is not None and len(located) == len(snippets):
        return [
            f"{_INSIDE_HTML_COMMENT} {s}" if span is not None and _in_spans(span[0], spans) else s
            for s, span in zip(snippets, located)
        ]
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


_MIN_BASE64_CHARS = 60
_BASE64_RE = re.compile(rf"[A-Za-z0-9+/]{{{_MIN_BASE64_CHARS},}}={{0,2}}")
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
    extra_text: str | None = None,
    extra_view: _NormalisedView | None = None,
) -> tuple[list[tuple[str, int]], str]:
    """Decode the Base64 runs in text that hold mostly printable UTF-8 text.

    Returns the decoded payloads with the line each one starts on, and a warning naming what was
    not decoded: a payload over the size limit, or the payloads after the total limit. The warning
    is empty when every payload was read, so a skipped payload is never silent. A line named in
    the warning is read through `line_map` when filler was collapsed, so it points at the original
    file. The line returned with a payload stays a line of `text`. When `extra_text` (such as a
    normalised view of `text`) is supplied, new candidates from it share the same budget without
    re-decoding duplicates already seen in `text`. `extra_view` maps a candidate of `extra_text`
    back to its source span in `text`, so an oversized normalised candidate is excused only by a
    decoded raw run inside that same span.
    """
    decoded_payloads: list[tuple[str, int]] = []
    skipped: list[str] = []
    oversized = 0
    if budget is None:
        budget = _Base64Budget()

    # Spans (start, end) in `text` of the raw runs, in order, with the run itself.
    raw_spans: list[tuple[int, int, str]] = []

    def _iter_candidates() -> Iterator[tuple[str, int, bool, tuple[int, int] | None]]:
        seen_raw: set[tuple[str, int]] = set()
        # Newline positions once, for the line of each payload.
        newline_positions = [i for i, char in enumerate(text) if char == "\n"]
        for match in _BASE64_RE.finditer(text):
            encoded = match.group(0)
            line_number = bisect_right(newline_positions, match.start()) + 1
            if extra_text is not None:
                seen_raw.add((encoded, line_number))
                raw_spans.append((match.start(), match.end(), encoded))
            yield encoded, line_number, False, None
        if extra_text is not None and extra_text != text:
            seen_extra: set[tuple[str, int] | tuple[str, int, int, int]] = set()
            extra_newlines = [i for i, char in enumerate(extra_text) if char == "\n"]
            for match in _BASE64_RE.finditer(extra_text):
                encoded = match.group(0)
                line_number = bisect_right(extra_newlines, match.start()) + 1
                if (encoded, line_number) in seen_raw:
                    continue
                span: tuple[int, int] | None = None
                if len(encoded) > _MAX_BASE64_CHARS:
                    # Each oversized occurrence is judged on its own source span.
                    key: tuple[str, int] | tuple[str, int, int, int] = (
                        encoded,
                        line_number,
                        match.start(),
                        match.end(),
                    )
                    if extra_view is not None:
                        span = extra_view.map_span(match.start(), match.end())
                else:
                    key = (encoded, line_number)
                if key in seen_extra:
                    continue
                seen_extra.add(key)
                yield encoded, line_number, True, span

    for encoded, line_number, from_extra, span in _iter_candidates():
        # The warning names the original file. The line stored with a payload stays in this
        # text; scan_text maps that one with the other findings.
        warning_line = _remap_line(line_number, line_map)

        if len(encoded) > _MAX_BASE64_CHARS:
            # Do not report a false oversized warning when NFKC merely merged a short
            # adjacent tail (e.g. a fullwidth character) onto an already-decoded raw Base64
            # run: the raw run must lie inside the same source span as this candidate, so a
            # separate token elsewhere on the line is never covered by it.
            if from_extra:
                if span is not None and any(
                    span[0] <= raw_start
                    and raw_end <= span[1]
                    and len(encoded) - len(raw) < _MIN_BASE64_CHARS
                    and budget.payloads.get(raw) is not None
                    and raw in encoded
                    for raw_start, raw_end, raw in raw_spans[
                        bisect_left(raw_spans, (span[0],)) : bisect_left(raw_spans, (span[1],))
                    ]
                ):
                    continue
            # Only the first oversized payload is described, so the warning stays short however
            # many there are; the rest are counted.
            if not oversized:
                skipped.append(
                    f"a Base64 payload of {len(encoded):,} characters on line {warning_line} is "
                    f"over the {_MAX_BASE64_CHARS:,}-character limit and was not decoded"
                )
            oversized += 1
            continue

        if (reuse_cached or from_extra) and encoded in budget.payloads:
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


# Common Cyrillic and Greek lookalike letters mapped to ASCII Latin equivalents.
# Ordinary accented Latin letters (é, ü, ñ, ç, ö, ß, ...) are intentionally left untouched.
# Every key below is NFKC-stable so folding runs cleanly after NFKC normalisation.
_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic uppercase
    "\u0410": "A",  # CYRILLIC CAPITAL LETTER A
    "\u0412": "B",  # CYRILLIC CAPITAL LETTER VE
    "\u0421": "C",  # CYRILLIC CAPITAL LETTER ES
    "\u0500": "D",  # CYRILLIC CAPITAL LETTER KOMI DE
    "\u0415": "E",  # CYRILLIC CAPITAL LETTER IE
    "\u041d": "H",  # CYRILLIC CAPITAL LETTER EN
    "\u04ba": "H",  # CYRILLIC CAPITAL LETTER SHHA
    "\u0406": "I",  # CYRILLIC CAPITAL LETTER BYELORUSSIAN-UKRAINIAN I
    "\u04c0": "I",  # CYRILLIC LETTER PALOCHKA
    "\u0408": "J",  # CYRILLIC CAPITAL LETTER JE
    "\u041a": "K",  # CYRILLIC CAPITAL LETTER KA
    "\u041c": "M",  # CYRILLIC CAPITAL LETTER EM
    "\u041e": "O",  # CYRILLIC CAPITAL LETTER O
    "\u0420": "P",  # CYRILLIC CAPITAL LETTER ER
    "\u051a": "Q",  # CYRILLIC CAPITAL LETTER QA
    "\u0405": "S",  # CYRILLIC CAPITAL LETTER DZE
    "\u0422": "T",  # CYRILLIC CAPITAL LETTER TE
    "\u0474": "V",  # CYRILLIC CAPITAL LETTER IZHITSA
    "\u051c": "W",  # CYRILLIC CAPITAL LETTER WE
    "\u0425": "X",  # CYRILLIC CAPITAL LETTER HA
    "\u0423": "Y",  # CYRILLIC CAPITAL LETTER U
    "\u04ae": "Y",  # CYRILLIC CAPITAL LETTER STRAIGHT U
    # Cyrillic lowercase
    "\u0430": "a",  # CYRILLIC SMALL LETTER A
    "\u0441": "c",  # CYRILLIC SMALL LETTER ES
    "\u0501": "d",  # CYRILLIC SMALL LETTER KOMI DE
    "\u0435": "e",  # CYRILLIC SMALL LETTER IE
    "\u04bb": "h",  # CYRILLIC SMALL LETTER SHHA
    "\u0456": "i",  # CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
    "\u0458": "j",  # CYRILLIC SMALL LETTER JE
    "\u04cf": "l",  # CYRILLIC SMALL LETTER PALOCHKA
    "\u043e": "o",  # CYRILLIC SMALL LETTER O
    "\u0440": "p",  # CYRILLIC SMALL LETTER ER
    "\u051b": "q",  # CYRILLIC SMALL LETTER QA
    "\u0455": "s",  # CYRILLIC SMALL LETTER DZE
    "\u0475": "v",  # CYRILLIC SMALL LETTER IZHITSA
    "\u051d": "w",  # CYRILLIC SMALL LETTER WE
    "\u0445": "x",  # CYRILLIC SMALL LETTER HA
    "\u0443": "y",  # CYRILLIC SMALL LETTER U
    "\u04af": "y",  # CYRILLIC SMALL LETTER STRAIGHT U
    # Greek uppercase
    "\u0391": "A",  # GREEK CAPITAL LETTER ALPHA
    "\u0392": "B",  # GREEK CAPITAL LETTER BETA
    "\u0395": "E",  # GREEK CAPITAL LETTER EPSILON
    "\u0397": "H",  # GREEK CAPITAL LETTER ETA
    "\u0399": "I",  # GREEK CAPITAL LETTER IOTA
    "\u039a": "K",  # GREEK CAPITAL LETTER KAPPA
    "\u039c": "M",  # GREEK CAPITAL LETTER MU
    "\u039d": "N",  # GREEK CAPITAL LETTER NU
    "\u039f": "O",  # GREEK CAPITAL LETTER OMICRON
    "\u03a1": "P",  # GREEK CAPITAL LETTER RHO
    "\u03a4": "T",  # GREEK CAPITAL LETTER TAU
    "\u03a5": "Y",  # GREEK CAPITAL LETTER UPSILON
    "\u03a7": "X",  # GREEK CAPITAL LETTER CHI
    "\u0396": "Z",  # GREEK CAPITAL LETTER ZETA
    # Greek lowercase
    "\u03b1": "a",  # GREEK SMALL LETTER ALPHA
    "\u03b2": "b",  # GREEK SMALL LETTER BETA
    "\u03b5": "e",  # GREEK SMALL LETTER EPSILON
    "\u03b6": "z",  # GREEK SMALL LETTER ZETA
    "\u03b7": "n",  # GREEK SMALL LETTER ETA
    "\u03b9": "i",  # GREEK SMALL LETTER IOTA
    "\u03f3": "j",  # GREEK LETTER YOT
    "\u03ba": "k",  # GREEK SMALL LETTER KAPPA
    "\u03bc": "u",  # GREEK SMALL LETTER MU
    "\u03bd": "v",  # GREEK SMALL LETTER NU
    "\u03bf": "o",  # GREEK SMALL LETTER OMICRON
    "\u03c1": "p",  # GREEK SMALL LETTER RHO
    "\u03c4": "t",  # GREEK SMALL LETTER TAU
    "\u03c5": "u",  # GREEK SMALL LETTER UPSILON
    "\u03c7": "x",  # GREEK SMALL LETTER CHI
}
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLE_MAP)


def _strip_cf_and_nfkc(text: str) -> str:
    """Remove Unicode category Cf format characters and apply NFKC in linear time."""
    if text.isascii():
        return text
    cf_table = {
        ord(ch): None for ch in set(text) if ord(ch) >= 128 and unicodedata.category(ch) == "Cf"
    }
    stripped = text.translate(cf_table) if cf_table else text
    if stripped.isascii():
        return stripped
    return unicodedata.normalize("NFKC", stripped)


def _is_nfkc_continuation(ch: str) -> bool:
    """True when ``ch`` can compose with the preceding character under NFKC."""
    cp = ord(ch)
    if cp < 128:
        return False
    return (
        unicodedata.category(ch).startswith("M")
        or 0x1100 <= cp <= 0x11FF
        or 0x3130 <= cp <= 0x318F
        # U+FF9E..U+FF9F are halfwidth Katakana voiced/semi-voiced marks; U+FFA0..U+FFDC are Jamo.
        or 0xFF9E <= cp <= 0xFFDC
        or ch in ("\u0e33", "\u0eb3")
    )


def _build_line_index_map(orig_line: str, fold_confusables: bool) -> tuple[list[int], list[int]]:
    """Map each character index of a normalised line back to [start, end) in ``orig_line``."""
    kept_chars: list[str] = []
    kept_pos: list[int] = []
    for idx, ch in enumerate(orig_line):
        if ord(ch) >= 128 and unicodedata.category(ch) == "Cf":
            continue
        kept_chars.append(ch)
        kept_pos.append(idx)

    char_starts: list[int] = []
    char_ends: list[int] = []
    n = len(kept_chars)
    i = 0
    while i < n:
        j = i + 1
        while j < n and _is_nfkc_continuation(kept_chars[j]):
            j += 1
        o_start = kept_pos[i]
        o_end = kept_pos[j - 1] + 1
        if j == i + 1 and ord(kept_chars[i]) < 128:
            char_starts.append(o_start)
            char_ends.append(o_end)
        else:
            piece = "".join(kept_chars[i:j])
            norm_piece = unicodedata.normalize("NFKC", piece)
            if fold_confusables:
                norm_piece = norm_piece.translate(_CONFUSABLE_TABLE)
            count = len(norm_piece)
            char_starts.extend([o_start] * count)
            char_ends.extend([o_end] * count)
        i = j
    return char_starts, char_ends


@dataclass
class _NormalisedView:
    """A normalised view of text paired with its original text for snippet recovery.

    Stripping Unicode Cf characters, applying NFKC and folding Cyrillic/Greek lookalikes
    never adds or removes ``\\n``, so line numbers in ``text`` match ``original`` 1-to-1.
    Per-line character index maps are built lazily only when a rule actually matches.
    """

    original: str
    text: str
    fold_confusables: bool = False
    _orig_lines: list[str] | None = field(default=None, init=False, repr=False)
    _norm_lines: list[str] | None = field(default=None, init=False, repr=False)
    _orig_line_starts: list[int] | None = field(default=None, init=False, repr=False)
    _norm_line_starts: list[int] | None = field(default=None, init=False, repr=False)
    _line_maps: dict[int, tuple[list[int], list[int]] | None] = field(
        default_factory=dict, init=False, repr=False
    )

    @property
    def changed(self) -> bool:
        return self.text is not self.original

    def _ensure_lines(self) -> None:
        if self._orig_lines is not None:
            return
        self._orig_lines = self.original.split("\n")
        self._norm_lines = self.text.split("\n")
        orig_starts: list[int] = []
        pos = 0
        for line in self._orig_lines:
            orig_starts.append(pos)
            pos += len(line) + 1
        norm_starts: list[int] = []
        pos = 0
        for line in self._norm_lines:
            norm_starts.append(pos)
            pos += len(line) + 1
        self._orig_line_starts = orig_starts
        self._norm_line_starts = norm_starts

    def _line_map(self, line_idx: int) -> tuple[list[int], list[int]] | None:
        if line_idx in self._line_maps:
            return self._line_maps[line_idx]
        assert self._orig_lines is not None and self._norm_lines is not None
        orig_line = self._orig_lines[line_idx]
        norm_line = self._norm_lines[line_idx]
        char_starts, char_ends = _build_line_index_map(orig_line, self.fold_confusables)
        if len(char_starts) != len(norm_line):
            self._line_maps[line_idx] = None
            return None
        result = (char_starts, char_ends)
        self._line_maps[line_idx] = result
        return result

    def map_span(self, start: int, end: int) -> tuple[int, int] | None:
        if not self.changed:
            return (start, end)
        if start < 0 or end <= start or end > len(self.text):
            return None
        self._ensure_lines()
        assert self._orig_lines is not None and self._norm_lines is not None
        assert self._orig_line_starts is not None and self._norm_line_starts is not None

        line_s = bisect_right(self._norm_line_starts, start) - 1
        col_s = start - self._norm_line_starts[line_s]
        if col_s == len(self._norm_lines[line_s]):
            orig_start = self._orig_line_starts[line_s] + len(self._orig_lines[line_s])
        else:
            lmap = self._line_map(line_s)
            if lmap is None or col_s >= len(lmap[0]):
                return None
            orig_start = self._orig_line_starts[line_s] + lmap[0][col_s]

        last = end - 1
        line_e = bisect_right(self._norm_line_starts, last) - 1
        col_e = last - self._norm_line_starts[line_e]
        if col_e == len(self._norm_lines[line_e]):
            orig_end = self._orig_line_starts[line_e] + len(self._orig_lines[line_e]) + 1
        else:
            lmap = self._line_map(line_e)
            if lmap is None or col_e >= len(lmap[1]):
                return None
            orig_end = self._orig_line_starts[line_e] + lmap[1][col_e]

        return (orig_start, orig_end)

    def recover_snippets(
        self, rule: Rule, norm_snippets: list[str]
    ) -> list[tuple[tuple[int, int] | None, str]]:
        """Map matched snippets from ``self.text`` back to their slices in ``self.original``."""
        if rule.pattern is not None:
            matches = list(rule.pattern.finditer(self.text))
            if len(matches) == len(norm_snippets):
                out: list[tuple[tuple[int, int] | None, str]] = []
                for match, snippet in zip(matches, norm_snippets):
                    span = self.map_span(match.start(), match.end())
                    orig_s = self.original[span[0] : span[1]] if span is not None else snippet
                    out.append((span, orig_s))
                return out

        recovered: list[tuple[tuple[int, int] | None, str]] = []
        after: dict[str, int] = {}
        prefix_only: set[str] = set()
        cursor = 0
        full_scans = 0
        misses = 0

        for idx, snippet in enumerate(norm_snippets):
            if not snippet:
                recovered.append((None, snippet))
                continue
            if misses >= _MAX_SNIPPETS_LOCATED:
                remaining = sum(1 for s in norm_snippets[idx:] if s)
                if remaining:
                    noun = "match" if remaining == 1 else "matches"
                    recovered.append((None, f"... ({remaining} more {noun} omitted)"))
                break

            has_prefix = snippet.endswith("...") and len(snippet) > 3
            prefix = snippet[:-3] if has_prefix else ""

            if snippet in after:
                start = after[snippet]
                if snippet in prefix_only:
                    pos = self.text.find(prefix, start)
                    if pos >= 0:
                        after[snippet] = pos + 1
                        cursor = pos + 1
                        span = self.map_span(pos, pos + len(prefix))
                        orig_s = (
                            self.original[span[0] : span[1]] + "..."
                            if span is not None
                            else snippet
                        )
                        recovered.append((span, orig_s))
                    continue
                pos = self.text.find(snippet, start)
                if pos >= 0:
                    after[snippet] = pos + 1
                    cursor = pos + 1
                    span = self.map_span(pos, pos + len(snippet))
                    orig_s = self.original[span[0] : span[1]] if span is not None else snippet
                    recovered.append((span, orig_s))
                    continue
                if has_prefix:
                    pos = self.text.find(prefix, start)
                    if pos >= 0:
                        prefix_only.add(snippet)
                        after[snippet] = pos + 1
                        cursor = pos + 1
                        span = self.map_span(pos, pos + len(prefix))
                        orig_s = (
                            self.original[span[0] : span[1]] + "..."
                            if span is not None
                            else snippet
                        )
                        recovered.append((span, orig_s))
                continue

            from_start = full_scans < _MAX_SNIPPETS_LOCATED
            if from_start:
                full_scans += 1
                start = 0
            else:
                start = cursor

            pos = self.text.find(snippet, start)
            if pos >= 0:
                after[snippet] = pos + 1
                cursor = pos + 1
                span = self.map_span(pos, pos + len(snippet))
                orig_s = self.original[span[0] : span[1]] if span is not None else snippet
                recovered.append((span, orig_s))
                continue
            if has_prefix:
                pos = self.text.find(prefix, start)
                if pos >= 0:
                    prefix_only.add(snippet)
                    after[snippet] = pos + 1
                    cursor = pos + 1
                    span = self.map_span(pos, pos + len(prefix))
                    orig_s = (
                        self.original[span[0] : span[1]] + "..." if span is not None else snippet
                    )
                    recovered.append((span, orig_s))
                    continue
            if not from_start:
                # Could be an out-of-order match past the full-scan budget: omit rather than
                # displaying normalised evidence as if it were original source text.
                remaining = sum(1 for s in norm_snippets[idx:] if s)
                if remaining:
                    noun = "match" if remaining == 1 else "matches"
                    recovered.append((None, f"... ({remaining} more {noun} omitted)"))
                break
            misses += 1
            recovered.append((None, snippet))
        return recovered


def _prepare_views(text: str) -> list[_NormalisedView]:
    """Prepare normalised views of ``text`` once before running rules.

    ASCII text returns the original string unchanged in O(1).
    Non-ASCII text strips Unicode Cf characters and applies NFKC. When Cyrillic or Greek
    lookalikes are present, a second view folds them to Latin so homoglyphs are caught
    without breaking native Cyrillic patterns.
    """
    if text.isascii():
        return [_NormalisedView(text, text)]
    cleaned = _strip_cf_and_nfkc(text)
    cleaned_text = text if cleaned == text else cleaned
    views = [_NormalisedView(text, cleaned_text, fold_confusables=False)]
    if not cleaned_text.isascii():
        folded = cleaned_text.translate(_CONFUSABLE_TABLE)
        if folded != cleaned_text:
            views.append(_NormalisedView(text, folded, fold_confusables=True))
    if cleaned_text is not text and any(_is_nfkc_continuation(ch) for ch in set(text)):
        # The raw text is read too, last: NFKC composes a character with a following combining
        # mark and so can lose a match the raw text has. Only text with such a mark pays for the
        # extra pass. Matches that both views find share an original span and are reported once.
        views.append(_NormalisedView(text, text))
    return views


def _rule_line_numbers(text: str, rule: Rule, snippets: list[str]) -> set[int]:
    if not snippets:
        return set()
    if rule.line_fn is not None:
        try:
            return set(rule.line_fn(text))
        except Exception:
            return set(_find_all_line_numbers(text, snippets))
    if rule.pattern is not None:
        return set(_pattern_line_numbers(text, rule.pattern))
    return set(_find_all_line_numbers(text, snippets))


def _match_rule_on_views(
    rule: Rule,
    views: list[_NormalisedView],
    *,
    need_lines: bool = True,
    spans_out: list[tuple[int, int] | None] | None = None,
) -> tuple[list[str], set[int], list[str]]:
    """Run ``rule`` across normalised views, recovering original snippets and line numbers.

    When ``spans_out`` is given it receives the original-text span of each returned snippet
    (None where a snippet could not be placed).
    """
    if rule.pattern is None and rule.check_fn is None:
        return [], set(), []
    if len(views) == 1 and not views[0].changed:
        text = views[0].text
        try:
            snippets = rule.match(text)
        except Exception:
            snippets = []
        if not snippets:
            return [], set(), []
        lines = _rule_line_numbers(text, rule, snippets) if need_lines else set()
        return snippets, lines, [text]

    recovered: list[tuple[tuple[int, int] | None, str]] = []
    seen_spans: set[tuple[int, int]] = set()
    seen_synthetic: set[str] = set()
    matched_texts: list[str] = []
    lines: set[int] = set()

    for view in views:
        try:
            view_snippets = rule.match(view.text)
        except Exception:
            view_snippets = []
        if not view_snippets:
            continue
        matched_texts.append(view.text)
        if need_lines:
            lines.update(_rule_line_numbers(view.text, rule, view_snippets))
        for span, orig_snippet in view.recover_snippets(rule, view_snippets):
            if span is not None:
                if span in seen_spans:
                    continue
                seen_spans.add(span)
            else:
                if orig_snippet in seen_synthetic:
                    continue
                seen_synthetic.add(orig_snippet)
            recovered.append((span, orig_snippet))

    if len(views) > 1:
        recovered.sort(key=lambda item: (item[0] is None, item[0][0] if item[0] else 0))
    if spans_out is not None:
        spans_out.extend(span for span, _ in recovered)
    return [snippet for _, snippet in recovered], lines, matched_texts


def _match_hidden_html_comments(text: str) -> tuple[list[str], set[int], list[str]]:
    """Run SG-027 using original HTML comment delimiters, normalising only each comment body."""
    if "<!--" not in text:
        return [], set(), []
    snippets: list[str] = []
    lines: set[int] = set()
    line, counted = 1, 0
    for start, end in html_comment_spans(text):
        line += text.count("\n", counted, start)
        counted = start
        raw_comment = text[start:end]
        body_end = end - 3 if raw_comment.endswith("-->") else end
        inner = text[start + 4 : body_end]
        if any(_is_hidden_comment_body(view.text) for view in _prepare_views(inner)):
            snippets.append(" ".join(raw_comment.split())[:_COMMENT_SNIPPET_LIMIT])
            lines.add(line)
    return snippets, lines, ([text] if snippets else [])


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

        # Derive text-reading and Base64 requirements from the active rules for this scan,
        # so rules appended or cleared after construction take effect immediately while a
        # listing-only rule set still skips text normalisation.
        has_sg008 = any(rule.id == "SG-008" for rule in self.rules)
        reads_text = has_sg008 or any(
            (rule.pattern is not None or rule.check_fn is not None)
            and not self._below_min_severity(rule.severity)
            for rule in self.rules
        )

        # Filler padding (SG-028) is a megabyte or more of one to three characters repeated.
        # Collapse it before every other text rule, which would otherwise read each of those
        # characters, and put their line numbers back onto the original file. The padding
        # rule itself still reads the original, so its own line is the line the run starts on.
        # A scan that runs only SG-028, or only listing rules, does not build that copy.
        # Other text rules still collapse when SG-028 itself was left out of the set.
        body = text
        line_map: list[int] = []
        if (
            reads_text
            and len(text) >= _FILLER_MIN_CHARS
            and any(
                rule.listing_fn is None and rule.id != RULE_FILLER_PADDING.id for rule in self.rules
            )
        ):
            body, line_map = _text_without_filler(text)

        # Text hidden in Unicode tag characters is read with every rule too, and the finding
        # says it was hidden. Each character of it knows the line it came from, taken from the
        # text itself: a line number is never read back from a snippet, which the skill wrote.
        hidden, hidden_owners = hidden_tag_text_with_lines(body) if reads_text else ("", [])
        # Normalise non-ASCII text once before the rules run (strip Unicode Cf characters,
        # apply NFKC, and fold Cyrillic/Greek lookalikes in a second view when present).
        # SG-008 and SG-028 still read unnormalised text; ASCII inputs skip this in O(1),
        # and so does a rule set that reads no text at all (a listing rule only).
        body_views: list[_NormalisedView] = _prepare_views(body) if reads_text else []
        # Base64 text payloads are decoded once and read with every rule but SG-008, which would
        # only flag the encoding again. A match in decoded text joins that rule's one finding,
        # with the line the payload sits on, so an encoded copy adds a snippet, not a second score.
        # Decoding runs whenever SG-008 is in the rule set, even below the reporting severity.
        reuse_cached = _base64_budget is not None
        budget = _base64_budget if _base64_budget is not None else _Base64Budget()
        if has_sg008:
            norm_body = body_views[0].text if body_views and body_views[0].changed else None
            decoded, scan_warning = _decode_base64_payloads(
                body,
                budget,
                reuse_cached=reuse_cached,
                line_map=line_map,
                extra_text=norm_body,
                extra_view=body_views[0] if norm_body is not None else None,
            )
        else:
            decoded, scan_warning = [], ""
        decoded_views = [
            (_prepare_views(payload), payload_line) for payload, payload_line in decoded
        ]

        # A finding whose match sits inside an HTML comment says so, where Markdown hides it.
        # scan_file decides from the path; text passed in directly is judged by its name.
        comments = _reads_html_comments(name) if _reads_comments is None else _reads_comments
        comment_spans = (
            html_comment_spans(text) if reads_text and comments and "<!--" in text else []
        )

        for rule in self.rules:
            if self._below_min_severity(rule.severity):
                continue
            # Other rules read the normalised collapsed text. SG-028 reads the original run;
            # SG-008 reads unnormalised body so it sees bidi controls, tags and Cf characters.
            subject = text if line_map and rule.id == RULE_FILLER_PADDING.id else body
            located: list[tuple[int, int] | None] = []

            if rule.id == _HTML_COMMENT_RULE_ID and not comments:
                continue
            if rule.id == _HTML_COMMENT_RULE_ID and rule.check_fn is _check_hidden_html_comments:
                snippets, line_numbers, matched_views = _match_hidden_html_comments(subject)
            elif rule.id in (RULE_FILLER_PADDING.id, "SG-008"):
                try:
                    snippets = rule.match(subject)
                except Exception:
                    snippets = []
                matched_views = [subject] if snippets else []
                if rule.id == "SG-008":
                    # These snippets are generated from invisible text and can share a visible
                    # prefix with unrelated source lines. Use their captured source locations.
                    # Only evidence the active rule returned counts: a custom SG-008 rule may
                    # return none of the Unicode snippets.
                    returned = set(snippets)
                    details = hidden_tag_match_details(subject)
                    unicode_matches = [(n, snip) for n, snip in details if snip in returned]
                    generated = {snippet for _, snippet in details}
                    searchable = [snippet for snippet in snippets if snippet not in generated]
                    line_numbers = set(_find_all_line_numbers(subject, searchable))
                    line_numbers.update(lineno for lineno, _ in unicode_matches)
                else:
                    line_numbers = _rule_line_numbers(subject, rule, snippets)
            else:
                snippets, line_numbers, matched_views = _match_rule_on_views(
                    rule, body_views, spans_out=located
                )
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
                for payload_views, payload_line in decoded_views:
                    found, _, matched_parts = _match_rule_on_views(
                        rule, payload_views, need_lines=False
                    )
                    found_decoded.extend((snippet, payload_line) for snippet in found)
                    if matched_parts:
                        matched_payloads.extend(matched_parts)
            if not snippets and not found_hidden and not found_decoded and not hits:
                continue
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
                matched = matched_views + ([hidden] if found_hidden else [])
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
                snippets = _mark_snippets_in_comments(
                    text,
                    rule,
                    snippets,
                    comment_spans,
                    located if body is text and len(located) == len(snippets) else None,
                )
            snippets = snippets + [f"[hidden in Unicode tag characters] {s}" for s in found_hidden]
            snippets += [f"[decoded base64] {snippet}" for snippet, _ in found_decoded]
            snippets += [snippet for _, snippet in hits]
            findings.append(
                Finding(
                    rule=rule, snippets=snippets, line_numbers=line_numbers, rated_severity=rated
                )
            )

        if listing is not None:
            # JSON strings have already been decoded by the listing parser. Scan each
            # string on its own so neighbouring fields cannot combine into an instruction.
            # Every text rule, so a rule added later reads these fields too; listing
            # rules (listing_fn) already read the parsed tools. Instructions, prompts
            # and resources are scanned the same way, and the finding names that place.
            text_rules = [
                r
                for r in self.rules
                if r.listing_fn is None and (r.pattern is not None or r.check_fn is not None)
            ]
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
            if not field_rules:
                if any(
                    r.id == "SG-108" and not self._below_min_severity(r.severity)
                    for r in self.rules
                ) and any(
                    not walk_schema_property_names(tool.input_schema)[1] for tool in listing.tools
                ):
                    scan_warning = scan_warning or (
                        "an MCP tool's input schema was too large to read in full; "
                        "property names past the limit were not checked"
                    )
            else:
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
                    scan_warning = scan_warning or (
                        "an MCP tool's input schema was too large to read in full; "
                        "property names past the limit were not checked"
                    )
                surfaces.extend(
                    (entry.label, entry.line, entry.values) for entry in listing.entries
                )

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
                            # The original decoded value is scanned: the field scanner's own
                            # normalised view strips invisible separators for matching and
                            # maps evidence back to this spelling, and its SG-008 rule (the
                            # built-in or a custom one) alone decides the invisible-character
                            # finding.
                            field_result = field_results.get(value)
                            if field_result is None:
                                field_result = field_scanner.scan_text(
                                    value, _base64_budget=budget, _reads_comments=comments
                                )
                                field_results[value] = field_result
                            if not field_result.scan_complete:
                                scan_warning = scan_warning or field_result.scan_warning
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
        paths = [
            p
            for p in all_files
            if p.suffix.lower() in exts or _is_agent_rule_file(p) or _is_tool_listing_file(p)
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
            path.relative_to(base).as_posix() for path in all_files if path not in selected
        ]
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
