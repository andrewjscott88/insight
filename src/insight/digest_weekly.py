"""Weekly reporting synthesis from the whole eligible window; no attack-rate or attribution inference."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from .brief_facts import _time, count_of, name_list
from .digest_eligibility import article_eligibility, finding_clauses
from .digest_facts import DigestData, _clean, _documents, _evidence
from .digest_provenance import evidence_groups, report_groups, source_profile
from .digest_reporting import report_angles
from .digest_types import DigestWeeklySynthesis, DigestWeeklyTopic
from .services.brief import BriefDocument
from .themes import THEMES


@dataclass(frozen=True)
class _Topic:
    name: str
    why: str
    check: str
    documents: tuple[BriefDocument, ...]


def _topics(data: DigestData, documents: dict[str, BriefDocument]) -> dict[str, _Topic]:
    grouped: dict[str, list[BriefDocument]] = {}
    wording: dict[str, tuple[str, str, str]] = {}
    eligible = {key: doc for key, doc in documents.items() if article_eligibility(doc).eligible}
    representatives = {group[0] for group in report_groups(eligible.values())}
    for identifier in sorted(representatives):
        doc = eligible[identifier]
        eligibility = article_eligibility(doc)
        if not eligibility.eligible or eligibility.reason in (
            'structured-advisory',
            'vulnerability-advisory',
        ):
            continue  # Vulnerability records and dated forecasts retain their dedicated context.
        angles = report_angles(doc)
        affirmative = [clause.casefold() for _, clause in finding_clauses(doc)]
        explicit = [
            theme
            for theme in THEMES
            if identifier in data.themes.get(theme.key, set())
            and any(word in clause for clause in affirmative for word in theme.words)
        ]
        if angles and angles[0].key != 'malware':
            angle = angles[0]
            key, words = 'finding:' + angle.key, (angle.topic, angle.why, angle.check)
        elif explicit:
            # Stable membership, not an inferred technical method or actor association.
            theme = sorted(explicit, key=lambda item: item.key)[0]
            term = next(word for word in theme.words if any(word in clause for clause in affirmative))
            key, words = (
                'term:' + theme.key + ':' + str(theme.words.index(term)),
                (
                    term.capitalize() + ' reporting',
                    'General context: a shared report term can guide a question, but it does not '
                    'establish a shared actor, outcome or cause.',
                    'Read the cited findings for the stated action and whether it was attempted or '
                    'succeeded. Compare the named systems and relevant logs before treating it as a match.',
                ),
            )
        elif angles:
            angle = angles[0]
            key, words = 'finding:' + angle.key, (angle.topic, angle.why, angle.check)
        else:
            continue  # Unspecified investigations cannot create a shared technical pattern.
        grouped.setdefault(key, []).append(doc)
        wording[key] = words
    return {key: _Topic(*wording[key], tuple(docs)) for key, docs in grouped.items()}


def _families(documents: tuple[BriefDocument, ...]) -> set[str]:
    return {p.publisher_family for doc in documents if (p := source_profile(doc)).publisher_family}


def weekly_synthesis(
    data: DigestData,
    *,
    start: datetime,
    end: datetime,
    periods: float,
) -> tuple[DigestWeeklySynthesis, str, tuple[str, ...], str]:
    """Describe breadth and carefully gated changes; one report has one primary reporting topic."""
    current = _documents(data, start, end)
    prior = {
        key: doc for key, doc in _documents(data, start - (end - start), start).items() if key not in current
    }
    topics, before = _topics(data, current), _topics(data, prior)
    current_eligible = {key: doc for key, doc in current.items() if article_eligibility(doc).eligible}
    total = sum(len(topic.documents) for topic in topics.values())
    previous_total = sum(len(topic.documents) for topic in before.values())
    checks = [row for row in data.source_checks if row[3] != 'not-configured']
    healthy = bool(checks) and all(
        status == 'success'
        and (checked := _time(success)) is not None
        and timedelta(0) <= end - checked <= timedelta(days=1)
        for _, _, _, status, success in checks
    )
    first_received = _time(data.first_received)
    current_families = set().union(*(_families(topic.documents) for topic in topics.values()))
    prior_families = set().union(*(_families(topic.documents) for topic in before.values()))
    comparable = (
        healthy
        and not data.truncated
        and periods >= 1
        and end - start == timedelta(days=7)
        and first_received is not None
        and first_received <= start - (end - start)
        and current_families == prior_families
    )
    rows = []
    for key, topic in topics.items():
        docs = topic.documents
        families, origins = _families(docs), len(evidence_groups(docs))
        count = len(report_groups(docs))
        old = before.get(key)
        old_count = len(report_groups(old.documents)) if old else 0
        old_origins = len(evidence_groups(old.documents)) if old else 0
        matched_coverage = old is not None and len(families & _families(old.documents)) >= 2
        valid = comparable and origins >= 2 and old_origins >= 2 and matched_coverage and previous_total > 0
        change: Literal['more-reporting', 'less-reporting', 'not-established'] = 'not-established'
        if valid:
            share, previous_share = count / total, old_count / previous_total
            if count >= old_count * 1.5 and count >= old_count + 2 and share > previous_share:
                change = 'more-reporting'
            elif old_count >= count * 1.5 and old_count >= count + 2 and share < previous_share:
                change = 'less-reporting'
        body = (
            f'{count_of(count, "distinct report")} across '
            f'{count_of(origins, "grouped origin")} '
            f'{"covers" if count == 1 else "cover"} {topic.name.lower()}.'
        )
        body += (
            ' This is recurring coverage across origins, not proof of repeated attacks.'
            if origins >= 2
            else ' This is an isolated reporting signal from one grouped origin.'
        )
        if valid:
            body += (
                f' The previous seven-day window had {count_of(old_count, "distinct report")} on this topic.'
            )
        if change == 'more-reporting':
            body += ' Both report count and share are higher; this does not establish more attacks.'
        elif change == 'less-reporting':
            body += ' Both report count and share are lower; this does not establish less risk.'
        rows.append(
            DigestWeeklyTopic(
                key=key,
                name=topic.name,
                reports=count,
                publisher_families=len(families),
                evidence_groups=origins,
                pattern='recurring' if origins >= 2 else 'isolated',
                change=change,
                previous_reports=old_count if valid else None,
                body=body,
                why_matters=topic.why,
                what_to_check=topic.check,
                evidence=_evidence(list(docs), start),
            )
        )
    rows.sort(
        key=lambda row: (
            row.change == 'not-established',
            row.pattern != 'recurring',
            -row.evidence_groups,
            -row.reports,
            row.key,
        )
    )
    selected = tuple(rows[:3])
    if data.truncated:
        comparison_note = 'The reading limit was reached, so weekly changes in reporting are not established.'
    elif first_received is None or first_received > start - (end - start) or periods < 1:
        comparison_note = (
            'Saved history does not span the full prior seven-day window; '
            'weekly changes in reporting are not established.'
        )
    elif end - start != timedelta(days=7):
        comparison_note = 'This window is not exactly seven days; no weekly direction comparison is made.'
    elif not healthy:
        comparison_note = (
            'Source-check history is missing, stale or includes a failed check; '
            'weekly changes in reporting are not established.'
        )
    elif current_families != prior_families:
        comparison_note = (
            'The technical publisher mix differs from the prior week; '
            'weekly changes in reporting are not established.'
        )
    elif not any(row.previous_reports is not None for row in rows):
        comparison_note = (
            'No topic has enough grouped origins in both windows for a direction comparison. '
            'The evidence supports reporting breadth only.'
        )
    elif any(row.change != 'not-established' for row in rows):
        comparison_note = (
            'Direction compares distinct report counts and shares from matched publisher sets. '
            'Publication choices and collection timing can still affect the result; '
            'it does not measure attacks.'
        )
    else:
        comparison_note = (
            'Comparable topics show no supported change in both report count and share. '
            'That does not establish stable attack activity or risk.'
        )
    synthesis = DigestWeeklySynthesis(
        topics=selected,
        basis='The full seven-day set supplies these topics, not just the leading daily article. '
        'Reports with specific findings have one primary topic; vague findings stay in the detail list. '
        'Matching links and substantive titles are counted once; '
        'shared publishers are one origin and independence is unverified. Recurring means coverage across '
        'origins, not repeated attacks. Source dates are used when stored; otherwise collection dates '
        'place reports in the window. Neither dates an attack. Vulnerabilities and EPSS stay separate. '
        'Direction requires count and share changes, multiple origins in both windows, matching publishers, '
        'enough earlier history and healthy current checks; this cannot remove publication bias.',
        comparison_note=comparison_note,
    )
    if not selected:
        headline = 'Weekly review: limited technical reporting'
        first = (
            'Eligible reports are available, but their saved detail does not establish a technical topic.'
            if any(
                article_eligibility(doc).reason == 'technical-observation'
                for doc in current_eligible.values()
            )
            else 'This week has no eligible technical reporting beyond vulnerability advisories.'
            if current_eligible
            else 'No eligible technical reporting falls in this seven-day window.'
        )
        return (
            synthesis,
            headline,
            (
                first,
                'Review the dated vulnerability context and source coverage; '
                'there is no supported broader pattern to summarize.',
            ),
            ('Which missing sources or report details would make next week’s picture more useful?'),
        )
    names = name_list([row.name.lower() for row in selected], limit=3)
    recurring = [row.name.lower() for row in selected if row.pattern == 'recurring']
    headline = _clean('Weekly landscape: ' + name_list([row.name.lower() for row in selected[:2]]), 110)
    first = f'The seven-day reporting picture spans {names}.'
    second = (
        'Coverage of ' + name_list(recurring, limit=3) + ' appears across several grouped origins; '
        'the reports do not establish one shared campaign.'
        if recurring
        else 'These are separate, limited reporting signals; '
        'none has support across multiple grouped origins.'
    )
    changed = next((row for row in selected if row.change != 'not-established'), None)
    if changed is not None:
        direction = 'more' if changed.change == 'more-reporting' else 'less'
        second = (
            f'{changed.name} has {direction} coverage by count and share than the previous seven days; '
            'this is a change in reporting, not a measure of attack activity.'
        )
    if len(current_eligible) == 1:
        first = f'One eligible report covers {names}; it cannot establish a weekly pattern.'
    question = (
        'Which of these reported behaviors can your evidence test, and which coverage gaps need review?'
    )
    return synthesis, headline, (first, second), question
