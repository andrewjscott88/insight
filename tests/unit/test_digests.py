"""Digest claims follow exact windows, visible evidence and dated estimates, without external calls."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.cve_scores import CveScores, EpssScore
from insight.digest import compose
from insight.digest_facts import DigestData, _epss
from insight.digest_types import Digest
from insight.models import AuditEvent, Document, Enrichment, KEVRecord, Note, SourceRun, WatchTerm
from insight.schemas import DocumentInput
from insight.services.brief import BriefDocument, BriefKev
from insight.services.digests import digest_preview

NOW = datetime(2026, 12, 2, 12, tzinfo=UTC)
CVE = 'CVE-2026-12345'
HOSTS = {
    'talos': 'blog.talosintelligence.com',
    'microsoft-ti': 'www.microsoft.com',
    'eset': 'www.welivesecurity.com',
    'securelist': 'securelist.com',
    'dfir-report': 'thedfirreport.com',
    'sans-isc': 'isc.sans.edu',
    'cisa-kev': 'www.cisa.gov',
}


def _doc(key: str, days: float, *, published: str = '', body: str = '') -> BriefDocument:
    return BriefDocument(
        key,
        'Saved ransomware report ' + key,
        'Source ' + key,
        'cisa-csaf' if published else 'talos',
        (NOW - timedelta(days=days)).isoformat(),
        published,
        body or (f'Released {published}.' if published else ''),
        '' if published else f'https://blog.talosintelligence.com/research/{key}',
        'Researchers observed attackers deploying Example malware in a targeted campaign.',
    )


def _data(*docs: BriefDocument) -> DigestData:
    return DigestData(
        tuple(docs),
        {d.id: 'CLEAR' for d in docs},
        {'ransomware': {d.id for d in docs}},
        {},
        (),
        {},
        (),
        (NOW - timedelta(days=50)).isoformat(),
    )


def _add(db: Session, title: str, age: float, *, tlp: str = 'CLEAR', body: str = '') -> Document:
    document, _ = services.ingest(
        db,
        DocumentInput(
            title=title,
            source_name='Synthetic source',
            source_url='https://blog.talosintelligence.com/research/' + title.replace(' ', '-'),
            body='Researchers observed attackers deploying Example ransomware in a targeted campaign. '
            + body,
            tlp=tlp,
        ),
        ref=services.SourceRef('talos', title),
    )
    document.created_at = (NOW - timedelta(days=age)).isoformat()
    return document


def test_daily_and_weekly_priorities_follow_their_distinct_evidence() -> None:
    data = replace(
        _data(
            replace(
                _doc('today', 0.2),
                source_key='talos',
            ),
            replace(
                _doc('week', 2),
                source_key='eset',
                source_url='https://www.welivesecurity.com/research/week',
                summary='Researchers observed ransomware deployed against test systems.',
            ),
            _doc('baseline', 8),
        ),
        mentions={CVE: {'today'}},
        kev=(BriefKev(CVE, 'Synthetic', 'Gateway', '2026-12-01', '', '', ransomware=True),),
        scores={
            CVE: CveScores(
                CVE,
                epss=EpssScore(0.31, 0.95, '2026-12-02'),
                epss_checked_at=(NOW - timedelta(hours=1)).isoformat(),
            )
        },
    )
    daily = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    weekly = compose(data, cadence='weekly', start=NOW - timedelta(days=7), end=NOW, as_of=NOW)
    assert daily.report_count == 1
    assert weekly.report_count == 2
    assert daily.headline.startswith('Daily')
    assert weekly.headline.startswith('Weekly')
    assert CVE in daily.summary[0]
    assert 'ransomware' in weekly.summary[0]
    assert {story.key for story in daily.stories} == {'known-exploitation'}
    assert weekly.stories[0].key == 'report:week'
    assert weekly.themes == ()
    assert weekly.weekly_synthesis is not None
    assert all('prior window' not in story.body for story in weekly.stories)
    assert 'prior window' not in daily.stories[0].body
    assert weekly.vulnerabilities.ransomware == 1
    assert weekly.vulnerabilities.epss_items[0].probability == 0.31
    assert weekly.source_ids == ('baseline', 'today', 'week')
    assert Digest.model_validate_json(weekly.model_dump_json()) == weekly


def test_windows_are_half_open_and_late_collection_is_not_a_new_threat() -> None:
    docs = (
        _doc('at-start', 1),
        _doc('before-start', 1.001),
        _doc('at-end', 0),
        _doc('future', -1),
        _doc('old-publication', 0.1, published='2020-01-01'),
        _doc('future-publication', 0.1, published='2026-12-03'),
        _doc('bad-publication', 0.1, published='2026-14-01'),
    )
    result = compose(_data(*docs), cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert result.report_count == 1
    assert result.catchup_report_count == 1
    assert set(result.source_ids) == {'at-start', 'before-start', 'old-publication'}
    assert any('not evidence of a new threat' in note for note in result.coverage)
    assert 'future-publication' not in result.model_dump_json()
    assert all(item.document_id != 'old-publication' for item in result.themes[0].evidence)


@pytest.mark.parametrize(
    ('date', 'checked', 'probability', 'status'),
    [
        ('2026-12-02', NOW - timedelta(hours=1), 0.0, 'current'),
        ('2026-11-29', NOW - timedelta(hours=1), 0.9, 'stale'),
        ('2026-12-02', NOW - timedelta(days=3), 0.9, 'stale'),
        ('2026-12-03', NOW - timedelta(hours=1), 0.9, 'future'),
        ('2026-12-02', NOW, 0.9, 'future'),
        ('bad-date', NOW - timedelta(hours=1), 0.9, 'invalid'),
        ('2026-12-02', NOW - timedelta(hours=1), float('nan'), 'invalid'),
    ],
)
def test_epss_is_dated_and_never_substitutes_zero(
    date: str,
    checked: datetime,
    probability: float,
    status: str,
) -> None:
    found = CveScores(CVE, epss=EpssScore(probability, None, date), epss_checked_at=checked.isoformat())
    score = _epss(CVE, found, NOW)
    assert score.status == status
    assert score.probability == (probability if status in ('current', 'stale') else None)
    missing = _epss(CVE, None, NOW)
    assert missing.status == 'missing'
    assert missing.probability is None


def test_stale_and_future_scores_do_not_lead_stories() -> None:
    data = replace(
        _data(_doc('report', 0.1)),
        mentions={CVE: {'report'}},
        scores={
            CVE: CveScores(
                CVE,
                epss=EpssScore(0.99, None, '2026-11-01'),
                epss_checked_at=(NOW - timedelta(hours=1)).isoformat(),
            )
        },
    )
    result = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert all(story.key != 'epss' for story in result.stories)
    assert result.vulnerabilities.stale_scores == 1
    assert result.vulnerabilities.epss_items[0].probability == 0.99


def test_truncated_and_empty_history_do_not_claim_rising_activity() -> None:
    data = replace(_data(*(_doc(str(i), 0.1) for i in range(5))), truncated=True)
    result = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert result.themes[0].change == 'no-history'
    assert 'above the earlier baseline' not in result.stories[0].body
    assert any('partial' in note for note in result.coverage)
    empty = compose(
        replace(_data(), first_received=''),
        cadence='daily',
        start=NOW - timedelta(days=1),
        end=NOW,
        as_of=NOW,
    )
    assert not empty.stories
    assert empty.report_count == 0
    assert any('does not mean there were no threats' in note for note in empty.coverage)


def test_snapshot_validation_rejects_unknown_fields_and_broken_provenance() -> None:
    digest = compose(
        _data(_doc('report', 0.1)), cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW
    )
    updates: tuple[dict[str, object], ...] = (
        {'secret': 'not allowed'},
        {'source_ids': []},
        {'tlp': 'unknown'},
        {'window_end': (NOW + timedelta(hours=1)).isoformat()},
    )
    for update in updates:
        with pytest.raises(ValidationError):
            Digest.model_validate(digest.model_dump() | update)


def test_public_preview_uses_only_visible_facts_and_does_not_write(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        visible = _add(db, 'Public ransomware', 0.1, body='Ransomware names ' + CVE)
        hidden = _add(db, 'Restricted project', 0.1, tlp='AMBER', body='Ransomware CVE-2026-55555')
        older = _add(db, 'Old public history', 20)
        _add(db, 'Future report', -0.1)
        db.add(WatchTerm(term='Private organisation priority'))
        db.add(Note(document_id=visible.id, body='Confidential analyst note'))
        db.add(
            KEVRecord(
                cve=CVE,
                vendor='Synthetic',
                product='Gateway',
                date_added='2026-12-01',
                due_date='',
                required_action='',
                ransomware_use='Known',
                changed_at=(NOW - timedelta(hours=1)).isoformat(),
            )
        )
        db.add(
            Enrichment(
                cve=CVE,
                provider='epss',
                fetched_at=(NOW - timedelta(hours=1)).isoformat(),
                payload=json.dumps({'data': [{'cve': CVE, 'epss': '0.2', 'date': '2026-12-02'}]}),
            )
        )
        db.flush()
        before = db.scalar(select(func.count()).select_from(AuditEvent))
        result = digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
        assert result.report_count == result.source_count == 1
        assert visible.id in result.source_ids
        assert older.id in result.source_ids
        assert hidden.id not in result.source_ids
        payload = result.model_dump_json()
        assert all(
            secret not in payload
            for secret in (
                'Restricted project',
                'CVE-2026-55555',
                'Private organisation priority',
                'Confidential analyst note',
            )
        )
        assert result.tlp == 'CLEAR'
        assert result.vulnerabilities.ransomware == 1
        assert result.vulnerabilities.epss_items[0].probability == 0.2
        wider = digest_preview(db, cadence='daily', max_tlp='AMBER', now=NOW)
        assert wider.report_count == 2
        assert wider.tlp == 'AMBER'


def test_explicit_calendar_cutoffs_and_source_status_use_same_end(
    session_factory: sessionmaker[Session],
) -> None:
    end, start = NOW - timedelta(days=1), NOW - timedelta(days=1, hours=23)
    with session_factory.begin() as db:
        _add(db, 'Inside the calendar window', 1.5)
        _add(db, 'After the cutoff', 0.5)
        db.add(
            SourceRun(
                source_key='cisa-kev',
                status='success',
                message='Synthetic',
                created_at=(end - timedelta(days=3)).isoformat(),
            )
        )
        db.add(
            SourceRun(
                source_key='cisa-kev',
                status='success',
                message='Synthetic',
                created_at=(end + timedelta(hours=1)).isoformat(),
            )
        )
        result = digest_preview(
            db, cadence='daily', max_tlp='CLEAR', now=NOW, window_start=start, window_end=end
        )
        assert result.window_start == start.isoformat()
        assert result.window_end == end.isoformat()
        assert result.report_count == 1
        assert any('different length' in note for note in result.coverage)
        assert any(
            'CISA' in note and 'no successful check in the last 24 hours' in note for note in result.coverage
        )


@pytest.mark.parametrize(
    'changes',
    [
        {'window_end': NOW + timedelta(seconds=1)},
        {'window_start': NOW},
        {'window_start': NOW - timedelta(days=9)},
        {'now': NOW.replace(tzinfo=None)},
    ],
)
def test_invalid_windows_are_refused(
    session_factory: sessionmaker[Session], changes: dict[str, datetime]
) -> None:
    with session_factory() as db, pytest.raises(ValueError, match='Digest'):
        digest_preview(db, cadence='daily', max_tlp='CLEAR', **({'now': NOW} | changes))


def test_known_exploitation_and_estimates_cannot_use_versions_after_the_cutoff(
    session_factory: sessionmaker[Session],
) -> None:
    """Regression: a later catalog update or cached score cannot become evidence at an earlier cutoff."""
    cves = [f'CVE-2026-{number}' for number in (10001, 10002, 10003)]
    end = NOW - timedelta(days=1)
    with session_factory.begin() as db:
        _add(db, 'A dated public report', 1.5, body='Ransomware ' + ' '.join(cves))
        for cve, added, changed in (
            (cves[0], '2026-11-30', end - timedelta(hours=1)),
            (cves[1], '2026-11-30', end + timedelta(hours=1)),
            (cves[2], '2026-12-02', end - timedelta(hours=1)),
        ):
            db.add(
                KEVRecord(
                    cve=cve,
                    vendor='Synthetic',
                    product='Gateway',
                    date_added=added,
                    due_date='',
                    required_action='',
                    changed_at=changed.isoformat(),
                )
            )
        db.add(
            Enrichment(
                cve=cves[0],
                provider='epss',
                fetched_at=(end + timedelta(hours=1)).isoformat(),
                payload=json.dumps({'data': [{'cve': cves[0], 'epss': '.98', 'date': '2026-12-01'}]}),
            )
        )
        result = digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW, window_end=end)
        assert result.vulnerabilities.known_exploited == 1
        assert result.vulnerabilities.kev_items[0].cve == cves[0]
        score = next(item for item in result.vulnerabilities.epss_items if item.cve == cves[0])
        assert score.status == 'future'
        assert score.probability is None
        assert all(story.key != 'epss' for story in result.stories)


def test_baseline_tlp_and_all_evidence_contribute_to_snapshot_label() -> None:
    data = replace(
        _data(_doc('current', 0.1), _doc('baseline', 2)),
        labels={'current': 'CLEAR', 'baseline': 'AMBER'},
        history_source=('first-report', 'AMBER+STRICT'),
    )
    result = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert result.tlp == 'AMBER+STRICT'
    assert set(result.source_ids) == {'current', 'baseline', 'first-report'}


def test_reporting_rise_needs_share_change_as_well_as_count_change() -> None:
    before = [_doc('old' + str(i), 2 + i * 0.1) for i in range(8)]
    recent = [_doc('new' + str(i), 0.1) for i in range(8)]
    # Whole reporting volume grows fourfold. A theme keeping the same share is not a rising threat.
    data = replace(_data(*before, *recent), themes={'ransomware': {d.id for d in before[:2] + recent[:2]}})
    result = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert result.themes[0].change == 'steady'
    assert 'above the earlier baseline' not in result.stories[0].body


def test_service_report_cap_is_explicit(
    session_factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    from insight.services import digests

    monkeypatch.setattr(digests, '_REPORT_CAP', 2)
    with session_factory.begin() as db:
        for i in range(3):
            _add(db, f'Synthetic report {i}', 0.1 + i * 0.1)
        result = digest_preview(db, cadence='daily', max_tlp='CLEAR', now=NOW)
        assert result.truncated
        assert result.report_count == 2
        assert result.themes[0].change == 'no-history'
        assert any('Counts and comparisons are partial' in note for note in result.coverage)


@pytest.mark.parametrize('dominant', ['credentials', 'phishing', 'supply-chain', 'ransomware'])
def test_landscape_evidence_drives_the_lead_even_with_incidental_ransomware_kev(dominant: str) -> None:
    """Regression: a single ransomware KEV match cannot displace the theme the reporting actually supports."""
    publishers = ('talos', 'microsoft-ti', 'eset', 'securelist', 'dfir-report', 'sans-isc')
    sources = (*publishers, 'talos', 'microsoft-ti', 'talos', 'microsoft-ti', 'talos', 'eset', 'cisa-kev')
    docs = [
        replace(
            _doc(str(i), 0.1),
            title='Synthetic landscape report ' + str(i),
            source_key=source,
            source_url=f'https://{HOSTS[source]}/report/{i}',
        )
        for i, source in enumerate(sources)
    ]
    other = next(key for key in ('credentials', 'phishing', 'supply-chain') if key != dominant)
    findings = {
        'credentials': 'Researchers observed credential theft by attackers.',
        'phishing': 'Researchers observed phishing that delivered malware.',
        'supply-chain': 'Researchers found malicious packages used by attackers.',
        'ransomware': 'Researchers observed ransomware deployed against test systems.',
        'data-theft': 'Researchers observed attackers who exfiltrated data.',
    }
    docs = [
        replace(doc, summary=findings[dominant if i < 6 else other if i < 10 else 'data-theft'])
        for i, doc in enumerate(docs)
    ]
    themes = {
        dominant: {d.id for d in docs[:6]},
        other: {d.id for d in docs[6:10]},
        'data-theft': {d.id for d in docs[10:12]},
    }
    themes.setdefault('ransomware', set()).add(docs[-1].id)
    data = replace(
        _data(*docs),
        themes=themes,
        mentions={CVE: {docs[-1].id}},
        kev=(BriefKev(CVE, 'Synthetic', 'Gateway', '2026-12-01', '', '', ransomware=True),),
        scores={
            CVE: CveScores(
                CVE,
                epss=EpssScore(0.001, None, '2026-12-02'),
                epss_checked_at=(NOW - timedelta(hours=1)).isoformat(),
            )
        },
    )
    result = compose(data, cadence='weekly', start=NOW - timedelta(days=7), end=NOW, as_of=NOW)
    daily = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert daily.themes[0].key == dominant
    assert daily.stories[0].key == 'theme:' + dominant
    assert result.themes == ()
    topic_name = {
        'credentials': 'passwords and sessions',
        'phishing': 'mail and social lures',
        'supply-chain': 'software supply chain',
        'ransomware': 'ransomware',
    }[dominant]
    assert topic_name in result.headline.lower()
    assert topic_name in result.summary[0]
    assert len(result.stories) == 5
    assert all(not story.key.startswith('theme:') for story in result.stories)
    assert any(story.key.startswith('report:') for story in result.stories)
    assert result.vulnerabilities.ransomware == 1
    assert result.vulnerabilities.epss_items[0].probability == 0.001
    assert result.stories[0].selection_basis
    assert daily.themes[0].report_share == daily.themes[0].reports / len(docs)


def test_weekly_does_not_leak_legacy_theme_directions_into_its_detail_cards() -> None:
    """Regression: old four-window comparisons cannot contradict the guarded weekly synthesis."""
    docs = [_doc(str(i), 0.1) for i in range(12)] + [_doc('before' + str(i), 8) for i in range(8)]
    publishers = ('talos', 'eset', 'securelist')
    docs = [
        replace(
            doc, source_key=publishers[i % 3], source_url=f'https://{HOSTS[publishers[i % 3]]}/report/{i}'
        )
        for i, doc in enumerate(docs)
    ]
    data = replace(
        _data(*docs),
        themes={
            'credentials': {d.id for d in docs[:7] + docs[12:]},
            'supply-chain': {d.id for d in docs[7:10]},
            'ransomware': {docs[10].id},
        },
    )
    result = compose(data, cadence='weekly', start=NOW - timedelta(days=7), end=NOW, as_of=NOW)
    assert result.themes == ()
    assert all(story.key.startswith('report:') for story in result.stories)
    assert result.weekly_synthesis is not None
    assert all(topic.change == 'not-established' for topic in result.weekly_synthesis.topics)
    assert all('prior window' not in story.body for story in result.stories)
    assert result.vulnerabilities.known_exploited == 0
    assert result.vulnerabilities.epss_items == ()
    assert all('four earlier' not in text for text in result.selection_basis)


def test_no_theme_can_fall_back_to_specific_known_exploitation_evidence() -> None:
    data = replace(
        _data(_doc('report', 0.1)),
        themes={},
        mentions={CVE: {'report'}},
        kev=(BriefKev(CVE, 'Synthetic', 'Gateway', '2026-12-01', '', ''),),
    )
    result = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert CVE in result.headline
    assert 'known exploitation affecting Synthetic Gateway' in result.headline
    assert result.stories[0].key == 'known-exploitation'
    assert result.stories[0].evidence[0].document_id == 'report'


@pytest.mark.parametrize('cadence', ['daily', 'weekly'])
def test_current_estimates_remain_supporting_context_without_displacing_reporting(cadence: str) -> None:
    """Regression: forecasts stay secondary, ordered with current estimates ahead of stale higher scores."""
    from typing import cast

    from insight.digest_types import Cadence

    cves = [f'CVE-2026-{number}' for number in (10001, 10002, 10003)]
    data = replace(
        _data(_doc('report', 0.1)),
        mentions={cve: {'report'} for cve in cves},
        scores={
            cve: CveScores(
                cve,
                epss=EpssScore(probability, None, date),
                epss_checked_at=(NOW - timedelta(hours=1)).isoformat(),
            )
            for cve, probability, date in zip(
                cves, (0.03, 0.04, 0.99), ('2026-12-02', '2026-12-02', '2026-11-01'), strict=True
            )
        },
    )
    result = compose(
        data,
        cadence=cast(Cadence, cadence),
        start=NOW - timedelta(days=1 if cadence == 'daily' else 7),
        end=NOW,
        as_of=NOW,
    )
    assert ('malware analysis' if cadence == 'daily' else 'malware tradecraft') in result.summary[0]
    score = result.vulnerabilities.epss_items[0]
    assert score.probability == 0.04
    assert score.cve == cves[1]
    assert score.score_date == '2026-12-02'
    assert score.status == 'current'
    assert 'in the next 30 days' in result.vulnerabilities.caveat
    assert '99%' not in '\n'.join(result.summary)
    assert all('EPSS' not in line for line in result.summary)
    assert len(result.summary) <= 2
    assert result.stories[0].topic == 'Malware tradecraft'
    assert 'ransomware' not in result.stories[0].evidence_basis  # Title words are not method evidence.


@pytest.mark.parametrize('state', ['missing', 'stale', 'future'])
def test_summary_does_not_present_unavailable_estimate_as_current(state: str) -> None:
    scores = (
        {}
        if state == 'missing'
        else {
            CVE: CveScores(
                CVE,
                epss=EpssScore(0.99, None, '2026-11-01' if state == 'stale' else '2026-12-03'),
                epss_checked_at=(NOW - timedelta(hours=1)).isoformat(),
            )
        }
    )
    data = replace(_data(_doc('report', 0.1)), mentions={CVE: {'report'}}, scores=scores)
    result = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert result.vulnerabilities.epss_items[0].status == state
    assert all('EPSS' not in line for line in result.summary)
    assert '99%' not in '\n'.join(result.summary)


def test_theme_shares_count_each_report_once_but_allow_overlapping_topics() -> None:
    data = replace(
        _data(_doc('a', 0.1), _doc('b', 0.2)), themes={'credentials': {'a', 'b'}, 'phishing': {'a'}}
    )
    result = compose(data, cadence='daily', start=NOW - timedelta(days=1), end=NOW, as_of=NOW)
    assert result.report_count == 2
    assert result.themes[0].report_share == 1
    assert result.themes[1].report_share == 0.5
    assert sum(theme.report_share for theme in result.themes) == 1.5
    assert any('need not add up to 100%' in note for note in result.coverage)
