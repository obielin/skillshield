"""Extract and inspect external domain names referenced by a skill."""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>()\[\]{}`]+", re.IGNORECASE)
_TRAILING_URL_PUNCTUATION = ".,;:!?"

_DEFAULT_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "github": (
        "github.com",
        "github.io",
        "githubusercontent.com",
        "githubassets.com",
        "github.blog",
        "github.dev",
    ),
    "pypi": ("pypi.org", "pythonhosted.org"),
    "npmjs": ("npmjs.com", "npmjs.org"),
    "anthropic": ("anthropic.com", "claude.ai"),
    "openai": ("openai.com", "chatgpt.com"),
    "google": (
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "withgoogle.com",
    ),
    "microsoft": (
        "microsoft.com",
        "azure.com",
        "visualstudio.com",
        "live.com",
        "office.com",
        "microsoftonline.com",
    ),
    "cloudflare": ("cloudflare.com", "workers.dev", "pages.dev", "cloudflareinsights.com"),
    "stripe": ("stripe.com", "stripe.dev"),
    "vercel": ("vercel.com", "vercel.app", "vercel.sh"),
    "docker": ("docker.com", "docker.io"),
    "huggingface": ("huggingface.co", "hf.co"),
    "gitlab": ("gitlab.com", "gitlab.io"),
}

_CONFUSABLE_CHARS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "ё": "e",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "ӏ": "l",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "ο": "o",
        "ρ": "p",
        "υ": "u",
        "ν": "v",
        "κ": "k",
        "τ": "t",
        "χ": "x",
        "ı": "i",
    }
)


def _load_brand_domains() -> dict[str, tuple[str, ...]]:
    path = Path(__file__).parent / "data" / "brand_domains.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            loaded: dict[str, tuple[str, ...]] = {}
            for brand, hosts in raw.items():
                if isinstance(brand, str) and isinstance(hosts, list):
                    cleaned = tuple(
                        h.strip().rstrip(".").lower()
                        for h in hosts
                        if isinstance(h, str) and h.strip()
                    )
                    if cleaned:
                        loaded[brand.strip().lower()] = cleaned
            if loaded:
                return loaded
    except (OSError, ValueError):
        pass
    return _DEFAULT_BRAND_DOMAINS


def _normalized_host(raw_url: str) -> str | None:
    cleaned = raw_url.rstrip(_TRAILING_URL_PUNCTUATION)
    if not cleaned:
        return None
    try:
        hostname = urlsplit(cleaned).hostname
    except ValueError:
        return None
    if not hostname:
        return None
    host = hostname.rstrip(".").lower()
    if "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


def find_url_hosts(text: str) -> list[tuple[str, str]]:
    """Return ``(matched_url, normalized_host)`` pairs in appearance order."""
    if "://" not in text:
        return []
    pairs: list[tuple[str, str]] = []
    for match in _URL_RE.finditer(text):
        raw = match.group(0).rstrip(_TRAILING_URL_PUNCTUATION)
        host = _normalized_host(raw)
        if host:
            pairs.append((raw, host))
    return pairs


def extract_domains(text: str) -> dict[str, dict[str, Any]]:
    """Return per-domain counts and 1-based physical line numbers for all URLs in ``text``."""
    if "://" not in text:
        return {}
    records: dict[str, dict[str, Any]] = {}
    for line_no, line in enumerate(text.split("\n"), start=1):
        if "://" not in line:
            continue
        for match in _URL_RE.finditer(line):
            host = _normalized_host(match.group(0))
            if not host:
                continue
            entry = records.get(host)
            if entry is None:
                records[host] = {"count": 1, "lines": [line_no]}
            else:
                entry["count"] += 1
                if entry["lines"][-1] != line_no:
                    entry["lines"].append(line_no)
    return dict(sorted(records.items()))


def _unicode_script(char: str) -> str:
    name = unicodedata.name(char, "")
    return name.split(" ", 1)[0] if name else ""


def is_punycode_or_mixed_script(host: str) -> bool:
    """True when ``host`` uses punycode (``xn--``) or mixes alphabetic Unicode scripts."""
    labels = host.split(".")
    if any(label.startswith("xn--") for label in labels):
        return True
    scripts = {_unicode_script(ch) for ch in host if ch.isalpha()}
    scripts.discard("")
    return len(scripts) > 1


_MULTI_TENANT_HOSTING_SUFFIXES = frozenset(
    {"pages.dev", "workers.dev", "vercel.app", "github.io", "gitlab.io"}
)


def _matches_official_domain(host: str, official_domains: tuple[str, ...]) -> bool:
    return any(host == official or host.endswith(f".{official}") for official in official_domains)


def _non_multi_tenant_domains(official_domains: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(d for d in official_domains if d not in _MULTI_TENANT_HOSTING_SUFFIXES)


def _is_trusted_domain(host: str, brands: dict[str, tuple[str, ...]] | None = None) -> bool:
    """True when ``host`` matches a non-multi-tenant official domain in ``brands``.

    Single-operator official domains (including cross-brand subdomains such as
    ``github.pypi.org``) are trusted, whereas multi-tenant user-content suffixes
    (``pages.dev``, ``workers.dev``, ``vercel.app``, ``github.io``, ``gitlab.io``)
    are never granted blanket trust.
    """
    brand_map = brands if brands is not None else _load_brand_domains()
    return any(
        _matches_official_domain(host, _non_multi_tenant_domains(domains))
        for domains in brand_map.values()
    )


def _multi_tenant_prefix(host: str) -> str | None:
    for suffix in _MULTI_TENANT_HOSTING_SUFFIXES:
        dot_suffix = f".{suffix}"
        if host.endswith(dot_suffix) and len(host) > len(dot_suffix):
            return host[: -len(dot_suffix)]
    return None


def matched_brand_lookalike(
    host: str, brands: dict[str, tuple[str, ...]] | None = None
) -> str | None:
    """Return a matching brand name when ``host`` impersonates a brand off its domains."""
    brand_map = brands if brands is not None else _load_brand_domains()
    if _is_trusted_domain(host, brand_map):
        return None
    folded = host.translate(_CONFUSABLE_CHARS)
    tenant_prefix = _multi_tenant_prefix(folded)
    if tenant_prefix is not None:
        registrable_body = tenant_prefix
    else:
        labels = folded.split(".")
        registrable_body = ".".join(labels[:-1]) if len(labels) > 1 else folded
    # Also check suffix labels before TLD, stripping common English prefix false positives.
    body_without_philanthropic = registrable_body.replace("philanthropic", "")
    for brand, official_domains in brand_map.items():
        if _matches_official_domain(host, _non_multi_tenant_domains(official_domains)):
            continue
        haystack = body_without_philanthropic if brand == "anthropic" else registrable_body
        if brand in haystack:
            return brand
    return None


def suspicious_idn_urls(text: str) -> list[str]:
    """Return unique URLs whose host is punycode (``xn--``) or mixes Unicode scripts."""
    seen: dict[str, None] = {}
    for raw, host in find_url_hosts(text):
        if is_punycode_or_mixed_script(host):
            seen.setdefault(raw, None)
    return list(seen)


def brand_lookalike_urls(text: str) -> list[str]:
    """Return unique URLs whose host contains a well-known brand outside its own domains."""
    pairs = find_url_hosts(text)
    if not pairs:
        return []
    brands = _load_brand_domains()
    seen: dict[str, None] = {}
    for raw, host in pairs:
        if matched_brand_lookalike(host, brands) is not None:
            seen.setdefault(raw, None)
    return list(seen)


def aggregate_domains(results: list[Any]) -> list[dict[str, Any]]:
    """Aggregate per-result domain inventories into a sorted JSON-serializable list."""
    merged: dict[str, dict[str, Any]] = {}
    for result in results:
        domains = getattr(result, "domains", None) or {}
        if not domains:
            continue
        file_name = getattr(result, "file_path", "") or result.skill_name
        for domain, info in domains.items():
            target = merged.setdefault(domain, {"count": 0, "files": {}})
            target["count"] += int(info.get("count", 0))
            existing_lines = target["files"].setdefault(file_name, set())
            existing_lines.update(info.get("lines") or [])

    return [
        {
            "domain": domain,
            "count": info["count"],
            "files": [
                {"file": fname, "lines": sorted(lines)}
                for fname, lines in sorted(info["files"].items())
            ],
        }
        for domain, info in sorted(merged.items())
    ]


def format_domains_text(
    domains: list[dict[str, Any]], *, escape_fn: Any = None, indent: str = "  "
) -> list[str]:
    """Format the ``External domains`` text section for CLI reports."""
    shown = escape_fn if escape_fn is not None else (lambda s: s)
    if not domains:
        return [f"{indent}External domains: none"]
    lines = [f"{indent}External domains:"]
    for entry in domains:
        locations = []
        for file_entry in entry["files"]:
            nums = ", ".join(str(n) for n in file_entry["lines"])
            label = "line" if len(file_entry["lines"]) == 1 else "lines"
            locations.append(f"{shown(file_entry['file'])} ({label} {nums})")
        lines.append(
            f"{indent}  {shown(entry['domain'])} ({entry['count']}): {', '.join(locations)}"
        )
    return lines
