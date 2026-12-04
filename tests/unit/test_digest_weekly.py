"""Weekly synthesis reflects the whole reporting window without forced novelty or unsupported trends."""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from insight import services
from insight.digest_facts import DigestData
from insight.digest_types import Digest
from insight.models import AuditEvent
from insight.services.brief import BriefDocument

from .test_digest_editorial import NOW, _compose, _data, _doc
from .test_digest_source_context import _report

PHISHING = 'Researchers observed phishing that delivered a backdoor.'
LOGIN = 'Researchers observed attackers guessing SSH passwords.'
MALWARE = 'Researchers observed attackers deploying malware on Linux servers.'


def _comparison() -> DigestData:
    docs: list[BriefDocument] = []
    for prefix, size, age, summary in (
        ('current-mail', 6, 1, PHISHING),
        ('current-linux', 2, 2, MALWARE),
        ('prior-mail', 2, 8, PHISHING),
        ('prior-linux', 4, 9, MALWARE),
    ):
        docs.extend(
            replace(_doc(prefix + str(i), age, source='B' if i % 2 else 'A'), summary=summary)
            for i in range(size)
        )
    return replace(
        _data(*docs),
        source_checks=(
            ('talos', 'Cisco', NOW.isoformat(), 'success', NOW.isoformat()),
            ('eset', 'ESET', NOW.isoformat(), 'success', NOW.isoformat()),
        ),
    )


def test_shared_best_article_does_not_make_weekly_a_relabelled_daily_brief() -> None:
    """Regression: weekly overview must synthesize older eligible evidence even when both select one lead."""
    recent = replace(_doc('latest', 0.1), summary=PHISHING)
    older = replace(_doc('week', 3, source='B'), summary=LOGIN)
    data = _data(recent, older)
    daily, weekly = _compose(data), _compose(data, 'weekly')
    assert daily.stories[0].key == weekly.stories[0].key
    assert daily.report_count == 1
    assert weekly.report_count == 2
    assert daily.weekly_synthesis is None
    assert weekly.weekly_synthesis is not None
    assert weekly.headline.startswith('Weekly landscape:')
    assert recent.title not in weekly.headline
    assert daily.summary != weekly.summary
    assert {topic.key for topic in weekly.weekly_synthesis.topics} == {
        'finding:phishing',
        'finding:remote-login',
    }
    assert 'mail and social lures' in weekly.summary[0]
    assert 'remote sign-in attacks' in weekly.summary[0]


def test_whole_week_counts_are_not_limited_to_five_detail_cards_or_five_evidence_links() -> None:
    docs = tuple(
        replace(_doc(str(i), i / 20 + 0.1, source='B' if i % 2 else 'A'), summary=PHISHING) for i in range(12)
    )
    result = _compose(_data(*docs), 'weekly')
    assert result.weekly_synthesis is not None
    topic = result.weekly_synthesis.topics[0]
    assert topic.reports == 12
    assert topic.evidence_groups == topic.publisher_families == 2
    assert topic.pattern == 'recurring'
    assert len(topic.evidence) == 5
    assert len(result.stories) <= 5
    assert set(result.source_ids) == {doc.id for doc in docs}
    assert _compose(_data(*reversed(docs)), 'weekly') == result


def test_syndication_and_one_busy_publisher_do_not_create_recurring_independent_coverage() -> None:
    first = replace(_doc('a'), summary=PHISHING, title='Synthetic duplicated technical campaign report')
    copy = replace(_doc('b', source='B'), summary=PHISHING, title=first.title)
    result = _compose(_data(first, copy), 'weekly')
    assert result.weekly_synthesis is not None
    topic = result.weekly_synthesis.topics[0]
    assert topic.reports == topic.evidence_groups == 1
    assert topic.pattern == 'isolated'
    assert 'limited reporting signals' in result.summary[1]
    same_outlet = _compose(
        _data(
            first,
            replace(
                copy,
                title='Different technical report from same outlet',
                source_key=first.source_key,
                source_url=first.source_url + '/other',
            ),
        ),
        'weekly',
    )
    assert same_outlet.weekly_synthesis is not None
    assert same_outlet.weekly_synthesis.topics[0].pattern == 'isolated'


def test_comparable_reporting_change_uses_count_share_and_multiple_origins() -> None:
    result = _compose(_comparison(), 'weekly')
    assert result.weekly_synthesis is not None
    topics = {row.key: row for row in result.weekly_synthesis.topics}
    assert topics['finding:phishing'].change == 'more-reporting'
    assert topics['finding:phishing'].previous_reports == 2
    assert topics['finding:linux'].change == 'less-reporting'
    assert 'change in reporting' in result.summary[1]
    assert 'not a measure of attack activity' in result.summary[1]


@pytest.mark.parametrize(
    'problem',
    ['rounded-history', 'truncated', 'missing-checks', 'failed', 'stale', 'publisher-change', 'no-baseline'],
)
def test_bad_baseline_or_collection_coverage_cannot_support_direction(problem: str) -> None:
    """Regression: rounded partial history and changing sources must not become weekly trend claims."""
    data = _comparison()
    if problem == 'rounded-history':
        data = replace(data, first_received=(NOW - timedelta(days=14) + timedelta(minutes=23)).isoformat())
    elif problem == 'truncated':
        data = replace(data, truncated=True)
    elif problem == 'missing-checks':
        data = replace(data, source_checks=())
    elif problem == 'failed':
        data = replace(data, source_checks=(('talos', 'Cisco', NOW.isoformat(), 'failed', NOW.isoformat()),))
    elif problem == 'stale':
        data = replace(
            data, source_checks=(('talos', 'Cisco', '', 'success', (NOW - timedelta(days=2)).isoformat()),)
        )
    elif problem == 'publisher-change':
        doc = replace(_doc('third-family', 8, source='C'), summary=MALWARE)
        data = replace(data, documents=(*data.documents, doc), labels={**data.labels, doc.id: 'CLEAR'})
    else:
        data = replace(data, documents=tuple(doc for doc in data.documents if doc.id.startswith('current')))
    result = _compose(data, 'weekly')
    assert result.weekly_synthesis is not None
    assert all(topic.change == 'not-established' for topic in result.weekly_synthesis.topics)
    assert all(topic.previous_reports is None for topic in result.weekly_synthesis.topics)
    assert 'more coverage' not in result.summary[1]
    assert 'less coverage' not in result.summary[1]
    note = result.weekly_synthesis.comparison_note
    if problem == 'rounded-history':
        assert 'does not span the full prior seven-day window' in note
    elif problem == 'publisher-change':
        assert 'publisher mix differs' in note
    elif problem in ('failed', 'stale', 'missing-checks'):
        assert 'Source-check history' in note


def test_missing_dates_and_negated_title_theme_never_become_method_or_attack_dates() -> None:
    doc = replace(
        _doc('one'),
        title='No ransomware evidence in this synthetic case',
        summary='Researchers observed malware. They did not find ransomware or SSH password guessing.',
    )
    result = _compose(replace(_data(doc), themes={'ransomware': {doc.id}}), 'weekly')
    assert result.weekly_synthesis is not None
    topic = result.weekly_synthesis.topics[0]
    assert topic.key == 'finding:malware'
    assert topic.pattern == 'isolated'
    assert topic.evidence[0].published_on is None
    assert topic.evidence[0].timing == 'date-unknown'
    assert 'otherwise collection dates' in result.weekly_synthesis.basis
    assert 'One eligible report' in result.summary[0]


def test_legacy_theme_cannot_turn_credential_stuffing_attempts_into_account_theft() -> None:
    """Regression: weekly term fallback must not inherit a broader success or attribution label."""
    doc = replace(
        _doc('attempts'),
        summary='Researchers observed attackers conducting credential stuffing against a gateway.',
    )
    result = _compose(replace(_data(doc), themes={'credentials': {doc.id}}), 'weekly')
    assert result.weekly_synthesis is not None
    topic = result.weekly_synthesis.topics[0]
    assert topic.name == 'Credential stuffing reporting'
    assert 'theft' not in topic.body
    assert 'theft' not in result.headline
    assert 'attempted or succeeded' in topic.what_to_check


def test_empty_and_advisory_only_weeks_make_no_broader_pattern() -> None:
    for data in (_data(), _data(_doc('advisory', released='2026-12-03'))):
        result = _compose(data, 'weekly')
        assert result.weekly_synthesis is not None
        assert result.weekly_synthesis.topics == ()
        assert result.headline == 'Weekly review: limited technical reporting'
        assert 'no supported broader pattern' in result.summary[1]


def test_vague_findings_from_multiple_publishers_cannot_invent_a_recurring_shared_topic() -> None:
    """Regression: a generic miscellaneous bucket cannot claim a pattern or crowd out specific methods."""
    docs = tuple(
        replace(
            _doc(key, source=source), summary='Researchers identified threat actors targeting a test service.'
        )
        for key, source in (('one', 'A'), ('two', 'B'))
    )
    result = _compose(_data(*docs), 'weekly')
    assert result.primary_report_count == 2
    assert result.stories
    assert result.weekly_synthesis is not None
    assert result.weekly_synthesis.topics == ()
    assert 'Eligible reports are available' in result.summary[0]


def test_weekly_topic_and_baseline_evidence_obey_reader_limit_without_writes(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory.begin() as db:
        public = _report(db, 'Synthetic current mail finding', 'talos', summary=PHISHING)
        hidden = _report(db, 'Hidden account finding', 'talos', age=3, tlp='AMBER', summary=LOGIN)
        prior = _report(db, 'Hidden prior account finding', 'talos', age=9, tlp='AMBER', summary=LOGIN)
        count = db.scalar(select(func.count()).select_from(AuditEvent))
        result = services.digest_preview(db, cadence='weekly', max_tlp='CLEAR', now=NOW)
        assert result.source_ids == (public.id,)
        assert hidden.id not in result.model_dump_json()
        assert prior.id not in result.model_dump_json()
        assert 'Remote sign-in attacks' not in result.model_dump_json()
        expanded = services.digest_preview(db, cadence='weekly', max_tlp='AMBER', now=NOW)
        assert expanded.tlp == 'AMBER'
        assert hidden.id in expanded.source_ids
        assert prior.id in expanded.source_ids
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == count


def test_weekly_dto_validates_contributors_and_legacy_snapshots_keep_defaults() -> None:
    result = _compose(_data(replace(_doc('one'), summary=PHISHING)), 'weekly')
    assert Digest.model_validate_json(result.model_dump_json()) == result
    old = result.model_dump()
    old.pop('weekly_synthesis')
    old['evidence_policy'] = 'technical-stories-v1'
    assert Digest.model_validate(old).weekly_synthesis is None
    corrupt = result.model_dump()
    corrupt['weekly_synthesis']['topics'][0]['evidence'][0]['document_id'] = 'missing'
    with pytest.raises(ValidationError, match='contributing reports'):
        Digest.model_validate(corrupt)
    corrupt = result.model_dump()
    corrupt['cadence'] = 'daily'
    with pytest.raises(ValidationError, match='cannot appear in a daily'):
        Digest.model_validate(corrupt)
