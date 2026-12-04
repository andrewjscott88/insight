"""Dated daily and weekly editorial products from visible evidence, without generated claims."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import cast

from .brief_facts import _source, _time, count_of
from .digest_editorial import _overview, _stories
from .digest_eligibility import article_eligibility
from .digest_facts import DigestData, _context_documents, _documents, _evidence, _known_date, _vulnerabilities
from .digest_provenance import evidence_groups, source_profile
from .digest_types import Cadence, Digest, DigestSourceCoverage, DigestTheme, Trend
from .digest_weekly import weekly_synthesis
from .schemas import most_restrictive
from .services.brief import BriefDocument
from .themes import THEMES


def _themes(
    data: DigestData,
    current: dict[str, BriefDocument],
    before: dict[str, BriefDocument],
    start: datetime,
    span: timedelta,
    periods: float,
) -> tuple[DigestTheme, ...]:
    from .landscape import compare

    current = {key: doc for key, doc in current.items() if article_eligibility(doc).eligible}
    before = {key: doc for key, doc in before.items() if article_eligibility(doc).eligible}
    rows = []
    previous = _documents(data, start - span, start).keys() & before.keys()
    for theme in THEMES:
        matched = data.themes.get(theme.key, set())
        docs = [doc for key, doc in current.items() if key in matched]
        old = len(matched & before.keys())
        if not docs and not old:
            continue
        change = compare(
            len(docs),
            old,
            periods,
            share_now=len(docs) / len(current) if current else 0,
            share_before=old / len(before) if before else 0,
        )
        rows.append(
            DigestTheme(
                key=theme.key,
                name=theme.name,
                reports=len(docs),
                sources=len({_source(doc) for doc in docs}),
                previous_reports=len(matched & previous),
                report_share=len(docs) / len(current) if current else 0,
                baseline_share=old / len(before) if before and periods else None,
                usual_per_period=change.usual,
                change=cast(Trend, change.label),
                evidence=_evidence(docs, start),
                publisher_families=len(
                    {
                        profile.publisher_family
                        for doc in docs
                        if (profile := source_profile(doc)).publisher_family
                    }
                ),
                evidence_groups=len(evidence_groups(docs)),
            )
        )
    return tuple(sorted(rows, key=lambda item: (-item.reports, -item.sources, item.key)))


def _source_mix(current: dict[str, BriefDocument]) -> tuple[DigestSourceCoverage, ...]:
    counts: dict[tuple[str, str], int] = {}
    for doc in current.values():
        profile = source_profile(doc)
        family = profile.publisher_family or 'Unclassified publishers'
        key = (family, profile.source_kind)
        counts[key] = counts.get(key, 0) + 1
    return tuple(
        DigestSourceCoverage(
            publisher_family=family, source_kind=kind, reports=count, share=count / len(current)
        )
        for (family, kind), count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    )


def _collection_summary(data: DigestData, end: datetime) -> str:
    if not data.source_checks:
        return 'Collection freshness is unknown: no source-check history is available.'
    fresh = failed = unconfigured = 0
    for _, _, attempt, status, success in data.source_checks:
        if status == 'not-configured':
            unconfigured += 1
            continue
        checked = _time(success)
        if status != 'success' and attempt:
            failed += 1
        elif checked is not None and timedelta(0) <= end - checked <= timedelta(days=1):
            fresh += 1
    total = len(data.source_checks) - unconfigured
    text = (
        f'{fresh} of {total} configured sources checked successfully in the last 24 hours.'
        if unconfigured and total
        else f'{fresh} of {total} sources checked successfully in the last 24 hours.'
        if total
        else 'No configured source checks are available.'
    )
    if failed:
        text += f' {failed} latest {"check failed" if failed == 1 else "checks failed"}.'
    stale = total - fresh - failed
    if stale:
        text += f' {stale} {"source has" if stale == 1 else "sources have"} no recent success.'
    if unconfigured:
        text += f' {unconfigured} {"source is" if unconfigured == 1 else "sources are"} not configured.'
    return text


def _coverage(
    data: DigestData,
    current: dict[str, BriefDocument],
    start: datetime,
    end: datetime,
    as_of: datetime,
    periods: float,
    cadence: Cadence,
    catchup: int,
) -> tuple[str, ...]:
    notes = [
        'Known publisher and CISA catalog dates define the reporting period; unknown dates use collection '
        'time. Neither date establishes when an attack happened.',
        'Publisher and catalog dates have day-level precision: their UTC calendar dates touched by the '
        'window are included. Exact collection times use half-open bounds.',
        'Older dated reports arriving now are catch-up context, not new reporting in this period.',
        'Counts describe saved current reports. Reprints can share a source; '
        'counts are not independent proof.',
        'Priorities, themes and threat updates require concrete technical reporting from recognized feeds. '
        'Journalism, opinion, commentary and ambiguous items are excluded. '
        'Source labels describe the publisher role, not a fact check of each claim.',
        'Article checks use the saved headline, link and bounded feed summary. They can miss useful research '
        'when a summary lacks detail. Updates use collection dates when publisher dates are not stored.',
        'Origin groups combine shared publisher families, matching report links and repeated titles. '
        'Feed metadata does not preserve full citation chains; independence is not verified.',
        'This is a view of collected reporting, not a measure of worldwide attack rates. '
        'Publisher access, customer coverage and publication choices shape what is visible.',
        'One report can match several themes. Their shares need not add up to 100%.',
        'CISA records known exploitation separately from its ransomware-use flag. EPSS is a dated forecast, '
        'not evidence of current attacks; missing estimates are not zero.',
    ]
    if catchup:
        notes.append(
            f'{count_of(catchup, "late arrival")} {"has" if catchup == 1 else "have"} '
            'an older known date; this is not evidence of a new threat.'
        )
    if data.truncated:
        notes.append(
            'The reading limit was reached. Counts and comparisons are partial; '
            'no rising or falling claim is made and the since-last count is unavailable.'
        )
    elif cadence == 'daily' and not periods:
        notes.append('There is not enough earlier reporting to compare this window with a baseline.')
    elif cadence == 'daily' and periods < 4:
        notes.append(f'The baseline covers only {periods:.1f} earlier windows, so the comparison is rough.')
    if end - start != timedelta(days=1 if cadence == 'daily' else 7):
        notes.append(
            'This supplied window has a different length; '
            'comparisons use earlier windows of the same duration.'
        )
    if as_of > end:
        notes.append(
            'This cutoff uses currently stored revisions and cached facts known by that time; '
            'it is not a reconstruction of replaced records.'
        )
    for _, name, attempt, status, success in data.source_checks:
        checked = _time(success)
        if status == 'not-configured':
            notes.append(f'{name}: not configured. It is not counted as a failed check.')
        elif checked is None:
            notes.append(f'{name}: no successful source check is recorded before the cutoff.')
        elif status != 'success' and attempt:
            notes.append(f'{name}: the latest check failed; last success {checked:%Y-%m-%d %H:%M UTC}.')
        elif end - checked > timedelta(days=1):
            notes.append(
                f'{name}: no successful check in the last 24 hours; '
                f'last success {checked:%Y-%m-%d %H:%M UTC}.'
            )
        else:
            notes.append(f'{name}: last successful check {checked:%Y-%m-%d %H:%M UTC}.')
    if not data.source_checks:
        notes.append('No source-check history is available; this cannot establish that collection is fresh.')
    if not current:
        notes.append('No eligible reporting falls in this window. That does not mean there were no threats.')
    return tuple(notes[:40])


def compose(
    data: DigestData,
    *,
    cadence: Cadence,
    start: datetime,
    end: datetime,
    as_of: datetime,
) -> Digest:
    """Make a bounded, evidence-linked digest; its caller has already applied the handling ceiling."""
    span = end - start
    current = _documents(data, start, end)
    before = {
        key: doc
        for key, doc in _documents(data, start - span * 4, start).items()
        if key not in current and article_eligibility(doc).eligible
    }
    watch_start = end - timedelta(days=7)
    watch = {
        key: doc for key, doc in _context_documents(data, watch_start, end).items() if key not in current
    }
    received = {
        key: doc
        for key, doc in _context_documents(data, start, end).items()
        if (_time(doc.created_at) or end) >= start
    }
    catchup = {
        key: doc
        for key, doc in received.items()
        if (known := _known_date(doc)) and known < start.date().isoformat()
    }
    first = _time(data.first_received)
    covered = min((start - first) / span, 4) if first is not None else 0
    periods = round(covered, 2) if covered >= 0.5 and not data.truncated else 0.0
    themes = _themes(data, current, before, start, span, periods)
    primary = {key: doc for key, doc in current.items() if article_eligibility(doc).eligible}
    watch_primary = {key: doc for key, doc in watch.items() if article_eligibility(doc).eligible}
    vulnerabilities = _vulnerabilities(data, primary, start, end)
    story_docs = primary
    story_themes = themes
    continuing = not primary and bool(watch_primary)
    if continuing:
        story_docs = watch_primary
        story_themes = _themes(data, watch_primary, {}, watch_start, timedelta(days=7), 0)
        vulnerabilities = _vulnerabilities(data, watch_primary, watch_start, end)
    stories = _stories(
        story_docs,
        story_themes if cadence == 'daily' else (),
        vulnerabilities,
        cadence,
        watch_start if continuing else start,
        continuing=continuing,
        classified_ids=set().union(*data.themes.values()) if data.themes else set(),
        mentioned_ids=set().union(*data.mentions.values()) if data.mentions else set(),
    )
    headline, summary, question = _overview(
        stories, cadence, len(current), len({_source(d) for d in current.values()})
    )
    synthesis = None
    if cadence == 'weekly':
        synthesis, headline, summary, question = weekly_synthesis(data, start=start, end=end, periods=periods)
    previous = _time(data.previous_cutoff or '')
    since_docs = (
        {
            key: doc
            for key, doc in _context_documents(data, previous, end).items()
            if (_time(doc.created_at) or end) >= previous
        }
        if previous is not None and previous <= end
        else {}
    )
    contributors = current | before | catchup | since_docs | (watch_primary if continuing else {})
    labels = [data.labels[key] for key in contributors if key in data.labels]
    sources = set(contributors)
    if periods and data.history_source is not None:
        sources.add(data.history_source[0])
        labels.append(data.history_source[1])
    return Digest(
        cadence=cadence,
        window_start=start.isoformat(),
        window_end=end.isoformat(),
        as_of=as_of.isoformat(),
        headline=headline,
        summary=summary,
        decision_question=question,
        selection_basis=(
            'Concrete technical findings and patterns across distinct origin groups guide priorities. '
            'Shared publishers and repeated coverage do not establish independent confirmation.',
            'Distinct report topics and publishers supply detail; a quiet window uses dated '
            'continuing watch. Collection health and missing scores never become the threat headline.',
            'Weekly synthesis compares the prior seven days only when saved history, source checks, '
            'publisher coverage and origin breadth support it; otherwise no direction is claimed.'
            if cadence == 'weekly'
            else 'Theme comparisons use up to four earlier windows; extra watch or since-last '
            'history and ineligible articles are kept out of that baseline.',
            'Up to five stories share technical findings without repeating report evidence. Journalism, '
            'opinion and commentary are excluded. Publisher assessments remain assessments; only saved '
            'CISA KEV records establish the known-exploitation label.',
        ),
        stories=stories,
        source_mix=_source_mix(current),
        primary_report_count=len(primary),
        evidence_policy='weekly-synthesis-v1' if cadence == 'weekly' else 'technical-stories-v1',
        weekly_synthesis=synthesis,
        themes=themes if cadence == 'daily' else (),
        vulnerabilities=vulnerabilities,
        coverage=_coverage(data, current, start, end, as_of, periods, cadence, len(catchup)),
        report_count=len(current),
        source_count=len({_source(d) for d in current.values()}),
        tlp=most_restrictive(*labels) if labels else 'CLEAR',
        truncated=data.truncated,
        source_ids=tuple(sorted(sources)),
        since_last_count=len(since_docs)
        if previous is not None and previous <= end and not data.truncated
        else None,
        since_last_at=previous.isoformat() if previous is not None and previous <= end else None,
        continuing_report_count=len(watch_primary) if continuing else 0,
        publication_date_unknown_count=sum(_known_date(doc) is None for doc in current.values()),
        catchup_report_count=len(catchup),
        coverage_summary=_collection_summary(data, end),
        vulnerability_scope='continuing' if continuing else 'current',
    )
