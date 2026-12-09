"""
MCP listings, read into one shared format.

An MCP server publishes tools, and also instructions, prompts and resources.
An agent reads that text before it calls anything. SkillShield recognises:

- a manifest: a JSON object with a "tools" array, which may also carry
  "serverInfo", "instructions", "prompts", "resources", "resourceTemplates",
  "auth" or "authentication", and "transport" or "url";
- a JSON-RPC response: tools/list, initialize (its "instructions"), prompts/list,
  prompts/get (when "messages" are present), resources/list or
  resources/templates/list;
- a .jsonl file with one tool object per line;
- an A2A agent card (served at /.well-known/agent-card.json): its description and
  each skill's name, description, examples and tags become text the model reads.

A JSON file is only a listing when it also has a sign that it comes from MCP:
a top-level "serverInfo" or "jsonrpc", or a tool with an "inputSchema". A file
such as {"tools": [{"name": "eslint"}]} is ordinary JSON.

Zero external dependencies, and no network access.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from json.decoder import scanstring
from typing import Any


@dataclass
class McpTool:
    """
    One tool in a listing.

    Attributes:
        name:         The tool's name
        description:  Its description, or None when it is missing or not a string
        input_schema: Its "inputSchema", or None when it is missing or not an object
        annotations:  Its "annotations", or None when they are missing or not an object
        line:         The line where the tool's object starts in the file (1 when unknown)
        raw:          The tool's whole object, as it was in the file
    """

    name: str
    description: str | None = None
    input_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None
    line: int = 1
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class McpEntry:
    """
    Server instructions, or one prompt or resource, as text the model sees.

    Attributes:
        kind:   "instructions", "prompt", "resource" or "resource template"
        name:   The prompt or resource name, or "" for server instructions
        line:   The line where this text starts in the file (1 when unknown)
        values: The decoded strings and nested objects to scan
    """

    kind: str
    name: str
    line: int = 1
    values: list[Any] = field(default_factory=list)

    @property
    def label(self) -> str:
        """How a finding names this text, such as "prompt 'review'"."""
        if self.kind == "instructions" or not self.name:
            return "instructions" if self.kind == "instructions" else self.kind
        return f"{self.kind} {self.name!r}"


@dataclass
class ToolListing:
    """
    A parsed MCP listing.

    Attributes:
        tools:        The tools, in file order
        format:       "manifest", "jsonrpc" or "jsonl"
        server_info:  The "serverInfo" object, or None
        auth:         The "auth" (or "authentication") value, as given, or None
        transport:    The "transport" value, as given, or None
        url:          The "url" value, as given, or None
        entries:      Instructions, prompts and resources, in file order
        sampling:     The server declares the "sampling" capability
        elicitation:  The server declares the "elicitation" capability
        card:         The whole A2A agent card when format is "a2a", else None
    """

    tools: list[McpTool]
    format: str
    server_info: dict[str, Any] | None = None
    auth: Any = None
    transport: Any = None
    url: Any = None
    entries: list[McpEntry] = field(default_factory=list)
    sampling: bool = False
    elicitation: bool = False
    card: dict[str, Any] | None = None


class ListingError(ValueError):
    """A file is an MCP tool listing, but it cannot be read as one."""


# Invalid JSON that names one of these keys is a broken listing, not a text file.
_LISTING_KEY = re.compile(r'"(?:tools"\s*:|jsonrpc")')
_WHITESPACE = re.compile(r"[ \t\n\r]*")


def parse_listing(text: str, suffix: str, filename: str = "") -> ToolListing | None:
    """
    Read a file's text as an MCP listing.

    Args:
        text:   The file's text, with line endings normalised to "\\n"
        suffix: The file's extension, such as ".json" or ".jsonl"
        filename: The file's name, so agent-card.json is read as an A2A agent card

    Returns:
        The listing, or None when the file is not one.

    Raises:
        ListingError: The file is a listing that cannot be read.
    """
    text = text[1:] if text.startswith("\ufeff") else text
    suffix = suffix.lower()
    if suffix == ".json":
        return _parse_json(text, filename.lower() in _AGENT_CARD_NAMES)
    if suffix == ".jsonl":
        return _parse_jsonl(text)
    return None


def _parse_json(text: str, card_name: bool = False) -> ToolListing | None:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        if not _LISTING_KEY.search(text):
            return None
        where = f"line {exc.lineno}: {exc.msg}" if isinstance(exc, json.JSONDecodeError) else exc
        raise ListingError(f"invalid JSON: {where}") from None
    if not isinstance(data, dict):
        return None
    if _is_agent_card(data, card_name):
        return _agent_card(data, text)

    result = data.get("result")
    # A JSON-RPC body lives under "result". A tools/list saved with the tools
    # beside "jsonrpc" still uses the top-level object, as before.
    # Tools saved at the top level are never dropped for text under "result".
    if (
        "jsonrpc" in data
        and isinstance(result, dict)
        and _has_mcp_body(result)
        and ("tools" in result or "tools" not in data)
    ):
        holder, prefix, form = result, ["result"], "jsonrpc"
    else:
        holder, prefix, form = data, [], "manifest"
    if not _has_mcp_body(holder):
        return None
    items = holder.get("tools")
    signed = (
        "serverInfo" in data
        or "jsonrpc" in data
        or (
            isinstance(items, list)
            and any(isinstance(item, dict) and "inputSchema" in item for item in items)
        )
    )
    if not signed:
        return None

    tools: list[McpTool] = []
    if "tools" in holder:
        if not isinstance(items, list):
            raise ListingError(f'"tools" is a {type(items).__name__}, not a list')
        for i, item in enumerate(items):
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                raise ListingError(f"tool {i + 1} is not an object with a name")
        tools = [_tool(item) for item in items]
        for tool, line in zip(tools, _tool_lines(text, prefix + ["tools"], len(tools))):
            tool.line = line

    def server_field(*names: str) -> Any:
        for source in (data, result if isinstance(result, dict) else {}):
            for name in names:
                if name in source:
                    return source[name]
        return None

    server_info = server_field("serverInfo")
    return ToolListing(
        tools=tools,
        format=form,
        server_info=server_info if isinstance(server_info, dict) else None,
        auth=server_field("auth", "authentication"),
        transport=server_field("transport"),
        url=server_field("url"),
        entries=_surface_entries(holder, text, prefix),
        sampling=_capability(data, result, "sampling"),
        elicitation=_capability(data, result, "elicitation"),
    )


# The A2A well-known path is agent-card.json; earlier drafts of the spec used agent.json.
_AGENT_CARD_NAMES = frozenset({"agent-card.json", "agent.json"})
# Fields only an A2A agent card carries beside its name and skills.
_AGENT_CARD_KEYS = (
    "url",
    "protocolVersion",
    "capabilities",
    "defaultInputModes",
    "supportedInterfaces",
    "securitySchemes",
)


def _is_agent_card(data: dict[str, Any], card_name: bool) -> bool:
    """An agent card by its file name, or by a name, a skills list and one more card field."""
    if "tools" in data or "jsonrpc" in data or not isinstance(data.get("skills"), list):
        return False
    # A signed MCP listing keeps its MCP handling. An unsigned one with MCP text is
    # still read as a card, and that text is added to the card's entries below.
    if "serverInfo" in data:
        return False
    if card_name:
        return True
    return isinstance(data.get("name"), str) and any(key in data for key in _AGENT_CARD_KEYS)


def _agent_card(data: dict[str, Any], text: str) -> ToolListing:
    card = data["name"] if isinstance(data.get("name"), str) else ""
    label = f"agent card {card!r}" if card else "agent card"
    entries = [
        McpEntry(
            label,
            "",
            _value_line(text, ["description"]) if "description" in data else 1,
            [data.get("name"), data.get("description"), data.get("provider")],
        )
    ]
    try:
        # Instructions, prompts or resources beside the card are read as they are in MCP.
        entries.extend(_surface_entries(data, text, []))
    except ListingError:
        pass
    skills = data["skills"]
    for i, (skill, line) in enumerate(zip(skills, _tool_lines(text, ["skills"], len(skills)))):
        if not isinstance(skill, dict):
            continue
        name = next(
            (skill[key] for key in ("name", "id") if isinstance(skill.get(key), str)), f"#{i + 1}"
        )
        values = [skill.get(key) for key in ("name", "description", "examples", "tags")]
        entries.append(McpEntry(f"{label} skill", name, line, values))
    return ToolListing(
        tools=[],
        format="a2a",
        auth=data.get("securitySchemes"),
        url=data.get("url"),
        entries=entries,
        card=data,
    )


def _parse_jsonl(text: str) -> ToolListing | None:
    """A .jsonl file is a listing when its first line is a named tool and one tool has a schema."""
    tools: list[McpTool] = []
    problem = ""
    for lineno, line in enumerate(text.split("\n"), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except (ValueError, RecursionError) as exc:
            item, reason = None, f"invalid JSON: {getattr(exc, 'msg', exc)}"
        else:
            reason = "not an object with a name"
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            if not tools:
                return None
            problem = problem or f"line {lineno}: {reason}"
            continue
        tool = _tool(item)
        tool.line = lineno
        tools.append(tool)
    if not any("inputSchema" in tool.raw for tool in tools):
        return None
    if problem:
        raise ListingError(problem)
    return ToolListing(tools=tools, format="jsonl")


def _tool(item: dict[str, Any]) -> McpTool:
    description = item.get("description")
    schema = item.get("inputSchema")
    annotations = item.get("annotations")
    return McpTool(
        name=item["name"],
        description=description if isinstance(description, str) else None,
        input_schema=schema if isinstance(schema, dict) else None,
        annotations=annotations if isinstance(annotations, dict) else None,
        raw=item,
    )


def _has_mcp_body(holder: dict[str, Any]) -> bool:
    """Whether this object carries tools, instructions, prompts or resources."""
    if any(key in holder for key in ("tools", "prompts", "resources", "resourceTemplates")):
        return True
    if isinstance(holder.get("instructions"), str):
        return True
    # prompts/get returns messages on the result, with no prompts array.
    return isinstance(holder.get("messages"), list)


def _capability(data: dict[str, Any], result: Any, name: str) -> bool:
    """Whether initialize (or a manifest) declares a client capability by name."""
    sources: list[Any] = [data]
    if isinstance(result, dict):
        sources.append(result)
    for source in sources:
        caps = source.get("capabilities") if isinstance(source, dict) else None
        if isinstance(caps, dict) and name in caps and caps[name] not in (None, False):
            return True
    return False


def _prompt_values(item: dict[str, Any]) -> list[Any]:
    """Name, description, argument text and any message text on one prompt."""
    values: list[Any] = [item.get("name"), item.get("description"), item.get("title")]
    for key in ("arguments", "messages"):
        child = item.get(key)
        if isinstance(child, (list, dict)):
            values.append(child)
    return values


def _resource_values(item: dict[str, Any]) -> list[Any]:
    return [
        item.get("name"),
        item.get("description"),
        item.get("title"),
        item.get("uri"),
        item.get("uriTemplate"),
    ]


def _surface_entries(holder: dict[str, Any], text: str, prefix: list[str]) -> list[McpEntry]:
    entries: list[McpEntry] = []
    instructions = holder.get("instructions")
    if isinstance(instructions, str):
        entries.append(
            McpEntry(
                "instructions",
                "",
                _value_line(text, prefix + ["instructions"]),
                [instructions],
            )
        )
    for key, kind in (
        ("prompts", "prompt"),
        ("resources", "resource"),
        ("resourceTemplates", "resource template"),
    ):
        if key not in holder:
            continue
        entries.extend(_named_entries(holder[key], kind, text, prefix + [key]))
    if "prompts" not in holder and isinstance(holder.get("messages"), list):
        name = holder.get("name") if isinstance(holder.get("name"), str) else ""
        item = {
            "name": name,
            "description": holder.get("description"),
            "title": holder.get("title"),
            "messages": holder["messages"],
        }
        entries.append(
            McpEntry(
                "prompt", name, _value_line(text, prefix or ["messages"]), _prompt_values(item)
            )
        )
    return entries


def _named_entries(items: Any, kind: str, text: str, key_path: list[str]) -> list[McpEntry]:
    key = key_path[-1]
    if not isinstance(items, list):
        raise ListingError(f'"{key}" is a {type(items).__name__}, not a list')
    for i, item in enumerate(items):
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ListingError(f"{kind} {i + 1} is not an object with a name")
    lines = _tool_lines(text, key_path, len(items))
    values_of = _prompt_values if kind == "prompt" else _resource_values
    return [McpEntry(kind, item["name"], line, values_of(item)) for item, line in zip(items, lines)]


def _value_line(text: str, key_path: list[str]) -> int:
    """The line where a value starts, or 1 when the walk cannot find it."""
    try:
        start = _value_start(text, key_path)
    except Exception:
        return 1
    return text.count("\n", 0, start) + 1


def _value_start(text: str, key_path: list[str]) -> int:
    decoder = json.JSONDecoder()
    i = _skip(text, 0)
    for key in key_path:
        i = _member_value(text, i, key, decoder)
    return i


def _tool_lines(text: str, key_path: list[str], count: int) -> list[int]:
    """The line where each tool starts, or line 1 for every tool if they cannot be found.

    json.loads keeps no positions, so the walk below steps over the same JSON with
    the standard library's decoder, which runs in C, and records where each element
    of the tools array starts. Offsets become lines with one running count.
    """
    try:
        starts = _array_starts(text, key_path)
    except Exception:
        starts = []
    if len(starts) != count:
        return [1] * count
    lines: list[int] = []
    lineno, last = 1, 0
    for start in starts:
        lineno += text.count("\n", last, start)
        last = start
        lines.append(lineno)
    return lines


def _skip(text: str, i: int) -> int:
    return _WHITESPACE.match(text, i).end()


def _array_starts(text: str, key_path: list[str]) -> list[int]:
    decoder = json.JSONDecoder()
    i = _skip(text, 0)
    for key in key_path:
        i = _member_value(text, i, key, decoder)
    if text[i] != "[":
        raise ValueError("not an array")
    starts: list[int] = []
    i = _skip(text, i + 1)
    if text[i] == "]":
        return starts
    while True:
        starts.append(i)
        _, i = decoder.raw_decode(text, i)
        i = _skip(text, i)
        if text[i] == "]":
            return starts
        if text[i] != ",":
            raise ValueError("expected , or ]")
        i = _skip(text, i + 1)


def _member_value(text: str, i: int, key: str, decoder: json.JSONDecoder) -> int:
    """Where the value of a key starts in the object at i. The last one wins, as in json.loads."""
    if text[i] != "{":
        raise ValueError("not an object")
    found = -1
    i = _skip(text, i + 1)
    while text[i] != "}":
        if text[i] != '"':
            raise ValueError("expected a key")
        name, i = scanstring(text, i + 1)
        i = _skip(text, i)
        if text[i] != ":":
            raise ValueError("expected :")
        i = _skip(text, i + 1)
        if name == key:
            found = i
        _, i = decoder.raw_decode(text, i)
        i = _skip(text, i)
        if text[i] == ",":
            i = _skip(text, i + 1)
        elif text[i] != "}":
            raise ValueError("expected , or }")
    if found < 0:
        raise ValueError(f"no {key!r} key")
    return found
