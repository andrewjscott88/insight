"""Fixed, source-based steps for a hunt plan; not detections or findings."""

from __future__ import annotations

from collections.abc import Iterable

from .hunt_guide import GuideSection, GuideTechnique
from .hunt_guide_ranking import rank_techniques
from .threat_library import library, technique_name

MAX_TECHNIQUES = 12


def planning_sections(
    ids: Iterable[str], *, ranking: tuple[GuideTechnique, ...] | None = None
) -> tuple[GuideSection, ...]:
    """Map known techniques to the pinned library's data sources, without inferring an actor."""
    lib = library()
    ranked = ranking if ranking is not None else rank_techniques(ids, {})
    found = tuple(item.id for item in ranked)
    steps = [
        'Choose the systems and dates to check. Confirm you have permission to search their logs.',
        'Check that the logs cover those dates. Start with a small sample and compare it with normal use.',
        'Use the checks below in your own search tool and review each lead against normal use.',
        'Record the time, host, account and source for each lead in your hunt or case tool. '
        'Send confirmed sightings or requests for more information back to Insight.',
    ]
    techniques: list[str] = []
    data: list[str] = []
    checks: list[str] = []
    check_urls: list[str] = []
    grouped: dict[str, list[str]] = {}
    for rank, item in enumerate(ranked[:MAX_TECHNIQUES], 1):
        tid = item.id
        tactic = item.tactics[0] if item.tactics else 'No tactic mapped'
        grouped.setdefault(tactic, []).append(
            f'{tid}: {technique_name(tid)}. Rank {rank}. {item.reason} Source: {item.source_url}'
        )
        context = lib.techniques.get(tid)
        parent = False
        if (context is None or not context.detections) and '.' in tid:
            context = lib.techniques.get(tid.split('.')[0])
            parent = bool(context and context.detections)
        if context is None or not context.detections:
            checks.append(f'{tid}: No log-based check is in this library. Read the technique page first.')
            continue
        for detection in context.detections[:3]:
            note = ' Uses the parent technique as a starting point.' if parent else ''
            checks.append(f'{tid}: Review {detection.name}.{note} Source: {detection.url}')
            check_urls.append(detection.url)
            data += [lib.data_components.get(c, c) for c in detection.components[:6]]
            data += list(detection.log_sources[:6])
    for tactic, lines in grouped.items():
        techniques.extend((f'Tactic: {tactic}', *lines))
    if len(found) > MAX_TECHNIQUES:
        techniques.append(
            f'Shows the first {MAX_TECHNIQUES} ranked techniques, grouped by tactic. '
            f'The JSON lists all {len(found)} with their reasons and report IDs.'
        )
    extra = [item.id for item in ranked[MAX_TECHNIQUES:] if item.report_ids]
    overflow = (
        (
            GuideSection(
                'Additional report techniques',
                tuple(
                    'Tagged on selected current reports: ' + ', '.join(extra[start : start + 60]) + '.'
                    for start in range(0, len(extra), 60)
                ),
            ),
        )
        if extra
        else ()
    )
    sources = list(dict.fromkeys(data))
    source_lines = sources[:30]
    if len(sources) > 30:
        source_lines.append('Shows the first 30 log and data sources. Use the technique pages for more.')
    return (
        GuideSection('Start the hunt', tuple(steps)),
        GuideSection(
            'Behaviours to check',
            tuple(checks) or ('Choose a report with a clear behaviour to test.',),
            reference_urls=tuple(check_urls),
        ),
        GuideSection(
            'Logs and data to gather',
            tuple(source_lines)
            or ('No log sources are mapped for this choice. Use the source report to plan what to collect.',),
        ),
        GuideSection(
            'Techniques and sources',
            tuple(techniques) or ('No fixed technique mapping is available.',),
            reference_urls=tuple(item.source_url for item in ranked[:MAX_TECHNIQUES]),
        ),
        *overflow,
    )
