"""Evidence-ranked digest priorities and their plain-language overview; no data access or model calls."""

from __future__ import annotations

from datetime import datetime

from .brief_facts import _source, count_of, name_list
from .digest_eligibility import article_eligibility
from .digest_facts import _clean, _evidence
from .digest_provenance import evidence_groups, priority_documents, report_groups, source_profile
from .digest_reporting import report_angles
from .digest_types import Cadence, DigestStory, DigestTheme, DigestVulnerabilityContext
from .services.brief import BriefDocument
from .themes import THEMES_BY_KEY


def _theme_story(theme: DigestTheme, cadence: Cadence, reason: str) -> DigestStory:
    context = THEMES_BY_KEY[theme.key]
    body = (
        f'{count_of(theme.reports, "report")} from {count_of(theme.sources, "source")} '
        f'{"mentions" if theme.reports == 1 else "mention"} {theme.name.lower()}.'
    )
    if cadence == 'weekly' and theme.usual_per_period is not None:
        body += (
            f' The prior window had {theme.previous_reports}; the earlier windows averaged '
            f'{theme.usual_per_period:.1f} where history is available.'
        )
    if theme.change == 'rising':
        body += ' Both the count and share of reports are above the earlier baseline.'
    elif theme.change == 'new':
        body += ' This topic was not seen in the available earlier reporting.'
    if theme.evidence:
        body += f' One named report: {theme.evidence[0].title}.'
    title = (
        f'{theme.name}: {count_of(theme.reports, "report")} from {count_of(theme.sources, "source")}'
        if theme.reports > 1
        else _attributed_title(
            theme.evidence[0].title, theme.evidence[0].source_name, theme.evidence[0].publisher_family
        )
        if theme.evidence
        else theme.name
    )
    return DigestStory(
        key='theme:' + theme.key,
        title=title,
        body=body,
        why_matters='General context: ' + context.impact,
        what_to_check=context.check,
        # Two diverse examples support the overview; the full theme retains its evidence and counts.
        evidence=theme.evidence[:2],
        selection_basis=reason + f' {theme.report_share:.0%} of priority-eligible reporting; '
        f'{count_of(theme.publisher_families, "publisher family", "publisher families")} and '
        f'{count_of(theme.evidence_groups, "origin group")}. '
        'Counts describe reports, not attacks. Independence is unverified.',
        claim_label='Publisher-reported pattern · Independence unverified',
        topic=theme.name,
        evidence_basis='Saved report words or explicit technique tags match this theme. '
        'The report counts do not measure attack volume.',
    )


def _known_story(
    vulnerabilities: DigestVulnerabilityContext,
) -> DigestStory | None:
    linked = [item for item in vulnerabilities.kev_items if item.evidence]
    if not linked:
        return None
    lead = linked[0]
    evidence = {item.document_id: item for kev in linked[:2] for item in kev.evidence}
    products = name_list([item.product for item in linked[:2]], limit=2)
    return DigestStory(
        key='known-exploitation',
        title=_clean(f'{lead.cve}: known exploitation affecting {lead.product}', 200),
        body=f'CISA lists {lead.cve} as used in attacks; its catalog addition is dated {lead.date_added}. '
        f'Linked reporting names {products}. '
        + ('CISA also records known ransomware use for this flaw. ' if lead.ransomware else '')
        + 'The catalog does not establish that attacks happened in this period or affected your systems.',
        why_matters='Known exploitation is evidence of real use of a flaw, so a match to software you use '
        'deserves review even when no probability estimate is available.',
        what_to_check='Check the named product and affected versions against your software inventory, then '
        "review the vendor's fix guidance and signs of misuse.",
        evidence=tuple(evidence.values())[:5],
        selection_basis='A saved CISA exploitation record is linked to visible report evidence; '
        'its ransomware flag and EPSS estimate are separate facts.',
        claim_label='CISA KEV record · Known exploitation',
        topic='Known exploitation',
        evidence_basis='Saved CISA KEV catalog record and linked visible reports. '
        'The catalog date is not an attack date.',
    )


def _attributed_title(title: str, source_name: str, family: str) -> str:
    publisher = family or source_name
    return _clean(f'{publisher} reports: {title}' if publisher else f'Unclassified report: {title}', 200)


def _report_story(doc: BriefDocument, start: datetime) -> DigestStory:
    evidence = _evidence([doc], start)
    item = evidence[0]
    if item.published_on:
        timing = f'Published {item.published_on}'
    elif item.catalog_added_on:
        timing = f'Added to the CISA catalog {item.catalog_added_on}'
    else:
        timing = f'Collected {item.collected_at[:10]}; the publisher date is not stored'
    profile = source_profile(doc)
    publisher = doc.source_name or 'The saved source'
    angles = report_angles(doc)
    advisory = article_eligibility(doc).reason in ('structured-advisory', 'vulnerability-advisory')
    signals = name_list([angle.signal for angle in angles], limit=2)
    body = (
        f'{publisher} describes {signals} in its saved technical summary.'
        if angles
        else f'{publisher} provides a specific vulnerability advisory. '
        'Its affected versions and prerequisites need to be checked in the saved report.'
        if advisory
        else f'{publisher} records a technical finding in the saved summary. '
        'The available detail does not support a more specific behavior label.'
    )
    why = (
        angles[0].why
        if angles
        else 'General context: a vulnerability matters where the affected product, version and access path '
        'match your systems. An advisory alone is not proof of exploitation.'
        if advisory
        else 'General context: a report can open a useful line of inquiry, but its title alone cannot '
        'establish a method, affected system or wider trend.'
    )
    check = (
        angles[0].check
        if angles
        else 'Match the advisory to your software inventory and exposed services. Read the affected-version '
        'and fix details before deciding what applies; keep observed exploitation separate from severity.'
        if advisory
        else 'Use the saved report to identify a testable behavior and the logs needed to check it. '
        'Record the evidence gap if those details are absent rather than treating the title as a finding.'
    )
    return DigestStory(
        key='report:' + doc.id,
        title=_attributed_title(doc.title, publisher, profile.publisher_family),
        body=body + f' {timing}.',
        why_matters=why,
        what_to_check=check,
        evidence=evidence,
        selection_basis='A concrete technical finding, with distinct report origins and topics preferred. '
        'Publisher assessments remain assessments; independence is unverified.',
        claim_label='Publisher assessment · Independence unverified',
        topic=angles[0].topic
        if angles
        else 'Vulnerability advisory'
        if advisory
        else 'Technical investigation',
        evidence_basis='Affirmative saved summary matches: ' + signals + '.'
        if angles
        else 'A structured advisory or specific affirmative vulnerability finding; '
        'no exploitation claim inferred.'
        if advisory
        else 'An affirmative technical finding is present, but its method is not detailed enough '
        'for a narrower label. No behavior is inferred from the title.',
    )


def _stories(
    current: dict[str, BriefDocument],
    themes: tuple[DigestTheme, ...],
    vulnerabilities: DigestVulnerabilityContext,
    cadence: Cadence,
    start: datetime,
    *,
    continuing: bool = False,
    classified_ids: set[str] | None = None,
    mentioned_ids: set[str] | None = None,
) -> tuple[DigestStory, ...]:
    current = {key: doc for key, doc in current.items() if article_eligibility(doc).eligible}
    candidates: list[tuple[tuple[float, ...], str, DigestStory]] = []
    # Even a direct caller cannot promote news by putting it into a theme or KEV evidence tuple.
    safe_kev = tuple(
        item.model_copy(update={'evidence': tuple(e for e in item.evidence if e.document_id in current)})
        for item in vulnerabilities.kev_items
    )
    known = _known_story(vulnerabilities.model_copy(update={'kev_items': safe_kev}))
    if known is not None:
        linked = [item for item in safe_kev if item.evidence]
        source_ids = {e.document_id for item in linked for e in item.evidence}
        breadth = len(evidence_groups(current[key] for key in source_ids if key in current))
        recent = any(item.date_added >= start.date().isoformat() for item in linked)
        rank = 1 if recent and breadth >= 2 else 3 if breadth >= 2 else 4
        candidates.append(((0, rank, -breadth), known.key, known))
    for theme in themes:
        if not theme.reports or any(e.document_id not in current for e in theme.evidence):
            continue
        supported = theme.evidence_groups >= 2 and theme.publisher_families >= 2
        changing = supported and theme.change in ('rising', 'new')
        if not supported:
            continue
        rank = 0 if changing else 3
        reason = (
            'A change reported across at least two conservatively grouped origins.'
            if changing
            else 'A recurring theme spanning more than one grouped origin.'
        )
        story = _theme_story(theme, cadence, reason)
        tier = min((source_profile(current[e.document_id]).priority for e in theme.evidence), default=1)
        candidates.append(((tier, rank, -theme.evidence_groups, -theme.publisher_families), story.key, story))
    documents = priority_documents(current.values())
    for order, doc in enumerate(documents):
        story = _report_story(doc, start)
        angles = report_angles(doc)
        detail_rank = 2 if angles and angles[0].key != 'malware' else 6
        candidates.append(
            (
                (
                    source_profile(doc).priority,
                    detail_rank,
                    doc.id not in (mentioned_ids or set()),
                    order,
                ),
                story.key,
                story,
            )
        )
    chosen: list[DigestStory] = []
    represented: set[str] = set()
    copies = {key: group[0] for group in report_groups(current.values()) for key in group}
    represented_sources: set[str] = set()
    represented_topics: set[str] = set()
    while candidates and len(chosen) < 5:
        candidates.sort(
            key=lambda row: (
                row[0][:2],
                row[2].topic in represented_topics,
                all(
                    (
                        source_profile(current[e.document_id]).publisher_family
                        or _source(current[e.document_id])
                    )
                    in represented_sources
                    for e in row[2].evidence
                ),
                row[0][2:],
                row[1],
            )
        )
        _, _, story = candidates.pop(0)
        ids = {item.document_id for item in story.evidence}
        groups = {copies[key] for key in ids}
        if ids and not groups.intersection(copies[key] for key in represented):
            if story.key.startswith('theme:') and any(s.key.startswith('theme:') for s in chosen):
                continue
            chosen.append(story)
            represented.update(ids)
            represented_topics.add(story.topic)
            represented_sources.update(
                source_profile(current[key]).publisher_family or _source(current[key]) for key in ids
            )
    if continuing:
        chosen = [
            story.model_copy(
                update={
                    'timing': 'continuing',
                    'body': 'Continuing watch from saved reporting; this is not new reporting in the current '
                    'window. ' + story.body,
                    'evidence': tuple(
                        item.model_copy(update={'timing': 'continuing'}) for item in story.evidence
                    ),
                }
            )
            for story in chosen
        ]
    return tuple(chosen)


def _threat_updates(
    current: dict[str, BriefDocument], priorities: tuple[DigestStory, ...], start: datetime
) -> tuple[DigestStory, ...]:
    """Add current technical findings without repeating a priority or a copy of its report."""
    docs = {key: doc for key, doc in current.items() if article_eligibility(doc).eligible}
    copies = {key: group[0] for group in report_groups(docs.values()) for key in group}
    used = {copies[e.document_id] for story in priorities for e in story.evidence if e.document_id in copies}
    updates: list[DigestStory] = []
    for doc in priority_documents(docs.values()):
        if copies[doc.id] in used:
            continue
        story = _report_story(doc, start)
        profile = source_profile(doc)
        updates.append(
            story.model_copy(
                update={
                    'key': 'update:' + doc.id,
                    'body': f'{profile.publisher_family} published technical findings. '
                    'Read the saved report for the evidence and its limits.',
                    'selection_basis': 'A current technical feed item with concrete findings in its saved '
                    'summary, or a structured advisory; not already shown in priorities.',
                }
            )
        )
        used.add(copies[doc.id])
        if len(updates) == 3:
            break
    return tuple(updates)


def _overview(
    stories: tuple[DigestStory, ...], cadence: Cadence, reports: int, sources: int
) -> tuple[str, tuple[str, ...], str]:
    period = 'Daily' if cadence == 'daily' else 'Weekly'
    if not stories:
        return (
            f'{period} review: build the evidence base',
            (
                'There is no eligible reporting in this window or the seven-day watch.',
                'Review source coverage and your intelligence requirements before drawing '
                'a threat conclusion.',
            ),
            'Which sources or intelligence requirements need attention to close this evidence gap?',
        )
    lead = stories[0]
    if lead.timing == 'continuing':
        return (
            _clean(f'Continuing watch: {lead.title}', 200),
            (
                'No new priority-eligible reporting falls in this window; '
                'the priorities below revisit dated saved evidence.',
                lead.why_matters,
            ),
            'Which of these earlier reports still matter to the systems and data you protect?',
        )
    if lead.key == 'known-exploitation':
        overview = lead.body.split('. ', 1)[0] + '.'
    elif lead.key.startswith('theme:'):
        overview = lead.body.split('. ', 1)[0] + '.'
        if cadence == 'weekly' and ' The prior window' in lead.body:
            overview += ' ' + lead.body.split('. ', 2)[1] + '.'
    else:
        overview = lead.body.split('. ', 1)[0] + '.'
    second = lead.why_matters
    return _clean(f'{period} focus: {lead.title}', 200), (overview, second), lead.what_to_check
