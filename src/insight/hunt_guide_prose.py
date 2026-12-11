"""Copyable, explicitly marked guide references and identifiers; evidence remains ordinary text."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Literal
from urllib.parse import urlsplit

# These hosts publish the fixed references used by guide builders. A host match alone never marks
# arbitrary evidence as a reference: its exact URL must also be supplied in section metadata.
REFERENCE_HOSTS = frozenset(
    {
        'attack.mitre.org',
        'cisa.gov',
        'www.cisa.gov',
        'learn.microsoft.com',
        'www.microsoft.com',
        'cloud.google.com',
        'unit42.paloaltonetworks.com',
        'blog.talosintelligence.com',
        'help.splunk.com',
        'docs.splunk.com',
        'www.elastic.co',
        'docs.securityonion.net',
    }
)
_IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z')
_TOKENS = re.compile(
    r'`[A-Za-z_][A-Za-z0-9_.]*`|[A-Za-z0-9_+.-]+(?:://[^\s<>"`]+)?',
    re.IGNORECASE,
)
_TRAILING = '.,;:!?)]}'
_KIND = Literal['url', 'code']


def reference_url(value: str) -> bool:
    """Accept exact HTTPS reference hosts, without credentials, ports or markup characters."""
    if not 0 < len(value) <= 1_200 or any(not '!' <= char <= '~' or char in '\\<>"\'`' for char in value):
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme == 'https'
            and parsed.hostname in REFERENCE_HOSTS
            and parsed.netloc.casefold() == parsed.hostname
            and parsed.port is None
        )
    except ValueError:
        return False


def _identifier(value: str) -> bool:
    return len(value) <= 120 and _IDENTIFIER.fullmatch(value) is not None


def _identifier_boundary(text: str, start: int, end: int) -> bool:
    # Positive ASCII delimiters reject numeric, encoded and Unicode continuations. A sentence-final dot
    # is punctuation only before whitespace/end; it must not split a longer domain into live pieces.
    before = text[start - 1] if start else ' '
    after = text[end] if end < len(text) else ' '
    if before not in ' \t\n([{"\'':
        return False
    if after == '.':
        return end + 1 == len(text) or text[end + 1] in ' \t\n'
    return after in ' \t\n)]},;!?"\''


def _spans(text: str, references: set[str], identifiers: set[str]) -> Iterator[tuple[int, int, str, _KIND]]:
    # Consume entire URLs before considering identifiers, so a marked token embedded in an untrusted
    # URL never escapes the evidence defanger. Literal spans cannot add HTML or Markdown structure.
    # A failed scheme consumes its whole run too: retrying at each hyphen/plus-separated suffix is
    # quadratic. Runs include numeric/underscore prefixes to keep malformed URLs opaque as well.
    for match in _TOKENS.finditer(text):
        raw = match.group()
        if '://' in raw:
            value = raw if raw in references else raw.rstrip(_TRAILING)
            if value in references and (match.start() == 0 or text[match.start() - 1] in ' \t\n([{"\''):
                yield match.start(), match.start() + len(value), value, 'url'
        else:
            value = raw.strip('`')
            end = match.end()
            if raw.endswith('.'):
                value = raw[:-1]
                end -= 1
            if value in identifiers and _identifier_boundary(text, match.start(), end):
                yield match.start(), end, value, 'code'


def bounded_annotations(
    lines: tuple[str, ...], reference_urls: tuple[str, ...], code_identifiers: tuple[str, ...]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Retain only valid, complete tokens that remain after text caps, in their supplied order."""
    references = tuple(dict.fromkeys(value for value in reference_urls[:64] if reference_url(value)))
    identifiers = tuple(dict.fromkeys(value for value in code_identifiers[:64] if _identifier(value)))
    if not references and not identifiers:
        return (), ()
    reference_set = set(references)
    identifier_set = set(identifiers)
    found = {
        (value, kind)
        for line in lines[:150]
        for _, _, value, kind in _spans(line, reference_set, identifier_set)
    }
    return (
        tuple(value for value in references if (value, 'url') in found),
        tuple(value for value in identifiers if (value, 'code') in found),
    )


def markdown_text(text: str) -> str:
    """Keep arbitrary prose as text, without HTML, links or Markdown sections."""
    escaped = text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    return re.sub(r'([\\`*_{}\[\]()#+!|~])', r'\\\1', escaped).replace('\n', ' ')


def prose_line(
    text: str,
    reference_urls: tuple[str, ...],
    code_identifiers: tuple[str, ...],
    *,
    defang: Callable[[str], str],
    markdown: bool = False,
) -> str:
    """Defang all ordinary prose, preserving only the builder's complete approved literal tokens."""
    references = {value for value in reference_urls[:64] if reference_url(value)}
    identifiers = {value for value in code_identifiers[:64] if _identifier(value)}
    if not references and not identifiers:
        plain = defang(text)
        return markdown_text(plain) if markdown else plain
    parts = []
    position = 0
    for start, end, value, kind in _spans(text, references, identifiers):
        plain = defang(text[position:start])
        parts.append(markdown_text(plain) if markdown else plain)
        parts.append(f'<{value}>' if markdown and kind == 'url' else f'`{value}`' if markdown else value)
        position = end
    plain = defang(text[position:])
    parts.append(markdown_text(plain) if markdown else plain)
    return ''.join(parts)
