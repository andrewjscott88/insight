"""Conservative report-local exclusions for guide candidates; never interpret text as instructions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .extraction import extract
from .flags import domain_flags, flags
from .hunt_guide_prose import REFERENCE_HOSTS

_REFERENCE = re.compile(r'^(?:references?|sources?|further reading|reference links)\s*:?$')
_EXCLUDED = re.compile(
    r'^(?:the\s+)?(?:following\s+)?(?:unrelated|excluded|unassociated|benign|false[- ]positive)\s+'
    r'(?:ip(?:v[46])?(?:s|\s+addresses)?|addresses|domains?|urls?|hashes|indicators?|iocs?)\b'
)
_CLAUSE = re.compile(
    r'\b(?:not (?:associated|related|linked|connected|involved) (?:with|to|in)|'
    r'unrelated to|excluded from|not (?:an? )?(?:ioc|indicator of compromise)|'
    r'do not (?:use|include) (?:these|the following))\b'
)
_HEADING = re.compile(r'^\s{0,3}#{1,6}\s+|^\s*[^\n:]{1,160}:\s*$')
_LIST_INTRO = re.compile(r'\b(?:following|listed below|these (?:ips|addresses|indicators))\b')
_INDICATOR_HEADING = re.compile(
    r'^(?:ip(?:v[46])?(?:s|\s+addresses)?|addresses|domains?|urls?|hashes|indicators?|iocs?)\b'
)
_POSITIVE_HEADING = re.compile(
    r'^(?:indicators(?: of compromise)?|iocs|malicious (?:ips|domains|indicators)|'
    r'technical details|analysis|conclusion|summary)\s*:?$'
)


def _heading(value: str) -> str:
    return value.strip().strip('#* _').casefold().strip()


@dataclass(frozen=True, slots=True)
class SourceExclusions:
    values: frozenset[tuple[str, str]]
    spans: tuple[tuple[int, int], ...]

    def excludes(self, kind: str, value: str, start: int, end: int) -> bool:
        return (kind, value) in self.values or any(
            begin <= start < end <= finish for begin, finish in self.spans
        )


def source_exclusions(body: str) -> SourceExclusions:
    """Exact canonical values in explicit exclusion/reference clauses or sections.

    A recognised section runs to the next heading. Inline negative clauses cover only that line.
    This intentionally makes no free-text judgement about other prose. Every occurrence in the
    report contributes context, regardless of the review status of its extracted observation.
    """
    excluded: set[tuple[str, str]] = set()
    spans: list[tuple[int, int]] = []
    active = False
    offset = 0
    for line in body.splitlines(keepends=True):
        clean = _heading(line)
        clause = bool(_CLAUSE.search(clean))
        starts = bool(_REFERENCE.fullmatch(clean) or _EXCLUDED.match(clean))
        starts |= clause and bool(
            _LIST_INTRO.search(clean) or (_HEADING.search(line) and _INDICATOR_HEADING.match(clean))
        )
        if starts:
            active = True
        elif _HEADING.search(line) or _POSITIVE_HEADING.fullmatch(clean):
            active = False
        if active or clause:
            excluded.update((item.kind, item.value) for item in extract(line))
            if spans and spans[-1][1] == offset:
                spans[-1] = (spans[-1][0], offset + len(line))
            else:
                spans.append((offset, offset + len(line)))
        offset += len(line)
    return SourceExclusions(frozenset(excluded), tuple(spans))


def reference_indicator(kind: str, value: str, source_url: str) -> bool:
    """Guide-specific rejection includes reference URL hosts; blocklist URL policy stays unchanged."""
    if flags(kind, value):
        return True
    if kind not in ('domain', 'url'):
        return False
    try:
        host = (urlsplit(value).hostname if kind == 'url' else value) or ''
        source_host = urlsplit(source_url).hostname or ''
    except ValueError:
        return True
    host = host.casefold().rstrip('.')
    source_host = source_host.casefold().rstrip('.')
    return bool(
        not host
        or domain_flags(host)
        or host in REFERENCE_HOSTS
        or (source_host and (host == source_host or host.endswith('.' + source_host)))
    )
