"""Guide indicator precision, honest report dates, and daily freshness are shared by both guide paths."""

from __future__ import annotations

import csv
import io
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from insight import services
from insight.guide_indicator_age import ReportAge, age_fields, age_guidance, indicator_age
from insight.guide_indicator_exclusions import SourceExclusions, reference_indicator, source_exclusions
from insight.models import Document, Entity, Observation
from insight.schemas import ActorLinkInput, AssessmentInput, SourceRatingInput
from insight.services import threat_guides as guide_service
from insight.services.actor_reports import ReportRef
from insight.services.threat_guides import sweep_list
from insight.threat_guide import SWEEP_COLUMNS, compose, sweep_csv, sweep_json
from insight.threat_library import library

from .test_hunt_guides import text
from .test_threat_guides import accept_all, report

NOW = datetime(2026, 12, 12, 12, tzinfo=UTC)


def _source(
    db: Session, title: str, body: str, *, days: int = 0, tlp: str = 'CLEAR'
) -> tuple[Document, ReportRef]:
    doc = report(db, title, body, tlp=tlp)
    doc.created_at = (NOW - timedelta(days=days)).isoformat()
    accept_all(db, doc)
    return doc, ReportRef(doc.id, doc.title, doc.tlp, doc.created_at, doc.source_name, 'linked', '')


@pytest.mark.parametrize(
    'heading',
    [
        'Unrelated IPs',
        '## Unrelated IP addresses',
        'Excluded IP addresses:',
        'The following IP addresses are not related to this activity:',
        'The following addresses are not associated with the actor:',
        'IP addresses (unrelated to this campaign):',
        '## IP addresses not associated with this campaign',
    ],
)
def test_explicit_lists_end_at_the_next_plain_positive_heading(heading: str) -> None:
    """Regression: source exclusions must survive spelling variants without swallowing the next IOC list."""
    body = f'{heading}\n\n- 8[.]8[.]4[.]4\n- 9.9.9.9\n\nIndicators of compromise\n- 1.1.1.1\n'
    policy = source_exclusions(body)
    assert policy.values == frozenset({('ip', '8.8.4.4'), ('ip', '9.9.9.9')})
    begin = body.index('8[.]')
    assert policy.excludes('ip', 'legacy-fragment', begin, begin + 4)
    assert not policy.excludes('ip', '1.1.1.1', body.index('1.1.1.1'), len(body) - 1)


def test_reference_sections_and_inline_negative_clauses_are_report_local() -> None:
    body = (
        'The IP 8.8.4.4 is not associated with this actor.\n'
        'A separate current indicator is 1.1.1.1.\n'
        'References:\nhttps://reference-r22.net/research\n'
        '## Indicators\ncurrent-r22.net\n'
    )
    policy = source_exclusions(body)
    assert ('ip', '8.8.4.4') in policy.values
    assert ('domain', 'reference-r22.net') in policy.values
    assert ('url', 'https://reference-r22.net/research') in policy.values
    assert ('ip', '1.1.1.1') not in policy.values
    assert ('domain', 'current-r22.net') not in policy.values


@pytest.mark.parametrize(
    ('kind', 'value', 'source', 'excluded'),
    [
        ('ip', '203.0.113.77', '', True),
        ('url', 'https://203.0.113.77/report', '', True),
        ('domain', 'learn.microsoft.com', '', True),
        ('url', 'https://learn.microsoft.com/reference', '', True),
        ('domain', 'blog.talosintelligence.com', '', True),
        ('url', 'https://blog.talosintelligence.com/research', '', True),
        ('domain', 'source-r22.net', 'https://source-r22.net/report', True),
        ('url', 'https://sub.source-r22.net/link', 'https://source-r22.net/report', True),
        ('domain', 'source-r22.net.attacker-r22.net', 'https://source-r22.net/report', False),
        ('domain', 'notmicrosoft.com', '', False),
        ('url', 'https://learn.microsoft.com@attacker-r22.net/path', '', False),
        ('url', 'https://[', '', True),
        ('sha256', 'a' * 64, '', False),
    ],
)
def test_reference_domains_cover_urls_without_suffix_or_userinfo_confusion(
    kind: str, value: str, source: str, excluded: bool
) -> None:
    assert reference_indicator(kind, value, source) is excluded


@pytest.mark.parametrize('excluded_review', ['unreviewed', 'rejected'])
def test_an_excluded_occurrence_removes_only_that_reports_contribution(
    db: Session, excluded_review: str
) -> None:
    """Regression: accepting a repeated positive mention did not honour the source's explicit exclusion."""
    doc, ref = _source(db, 'Contradictory source', 'Candidate 8.8.4.4.\nUnrelated IPs:\n8[.]8[.]4[.]4')
    observations = db.scalars(
        select(Observation).where(Observation.document_id == doc.id).order_by(Observation.start_offset)
    ).all()
    assert len(observations) == 2
    services.set_observation_status(db, observations[1].id, excluded_review)
    assert sweep_list(db, [ref], max_tlp='CLEAR', now=NOW) == ([], False)
    positive, other = _source(db, 'Independent positive report', '8.8.4.4', days=15)
    entries, truncated = sweep_list(db, [ref, other], max_tlp='CLEAR', now=NOW)
    assert not truncated
    [entry] = entries
    assert entry.reports == (positive.id,)
    assert entry.first_seen == entry.last_seen == positive.created_at
    assert entry.age is not None
    assert entry.age.age_report_id == positive.id


def test_current_report_state_and_metadata_are_rechecked(db: Session) -> None:
    """Regression: stale caller references must not bypass a later TLP raise or revision change."""
    doc, ref = _source(db, 'Current report', 'current-source-r22.net', days=90)
    doc.created_at = NOW.isoformat()
    doc.source_name = 'Fresh source'
    services.rate_source(db, SourceRatingInput(source_name='Fresh source', reliability='A', half_life_days=7))
    [entry], _ = sweep_list(db, [ref], max_tlp='CLEAR', now=NOW)
    assert entry.last_seen == NOW.isoformat()
    assert entry.age is not None
    assert entry.age.half_life_days == 7
    assert entry.age.age_weight == 1
    doc.tlp = 'AMBER'
    assert sweep_list(db, [ref], max_tlp='CLEAR', now=NOW) == ([], False)
    doc.tlp, doc.is_current = 'CLEAR', False
    assert sweep_list(db, [ref], max_tlp='CLEAR', now=NOW) == ([], False)
    doc.is_current = True
    assert sweep_list(db, [replace(ref, tlp='AMBER')], max_tlp='CLEAR', now=NOW) == ([], False)


def test_hidden_exclusions_and_source_ratings_do_not_change_a_public_sweep(db: Session) -> None:
    visible, ref = _source(db, 'Visible report', '9.9.9.9')
    before = sweep_list(db, [ref], max_tlp='CLEAR', now=NOW)
    hidden, private = _source(db, 'Hidden source', 'Unrelated IPs:\n9.9.9.9', tlp='AMBER')
    hidden.source_name = 'Private fast source'
    services.rate_source(
        db, SourceRatingInput(source_name='Private fast source', reliability='A', half_life_days=1)
    )
    after = sweep_list(db, [ref, replace(private, tlp='CLEAR')], max_tlp='CLEAR', now=NOW)
    assert after == before
    [entry], _ = sweep_list(db, [ref, private], max_tlp='AMBER', now=NOW)
    assert entry.reports == (visible.id,)
    assert entry.age is not None
    assert entry.age.half_life_days == 30


@pytest.mark.parametrize(
    ('days', 'weight', 'stale'), [(29, 0.511687, False), (30, 0.5, True), (60, 0.25, True)]
)
def test_half_life_boundary_keeps_stale_indicators_as_retro_hunt_only(
    db: Session, days: int, weight: float, stale: bool
) -> None:
    _, ref = _source(db, 'Age boundary', '9.9.9.9', days=days)
    [entry], _ = sweep_list(db, [ref], max_tlp='CLEAR', now=NOW)
    assert entry.age is not None
    assert entry.age.age_weight == weight
    assert entry.age.stale is stale
    assert entry.age.recommended_use == ('retro_hunt_only' if stale else 'review_before_use')
    assert entry.age.observed_first_seen is entry.age.observed_last_seen is None
    assert entry.age.date_basis == 'report_added'


def test_source_half_life_override_never_ages_a_file_hash(db: Session) -> None:
    _, ref = _source(db, 'Fast source', '9.9.9.9\n' + 'a' * 64, days=7)
    services.rate_source(
        db, SourceRatingInput(source_name=ref.source_name, reliability='B', half_life_days=7)
    )
    entries, _ = sweep_list(db, [ref], max_tlp='CLEAR', now=NOW)
    ages = {entry.kind: entry.age for entry in entries}
    assert ages['ip'] is not None
    assert ages['ip'].age_weight == 0.5
    assert ages['ip'].stale
    assert ages['sha256'] is not None
    assert ages['sha256'].half_life_days is None
    assert ages['sha256'].age_weight == 1
    assert not ages['sha256'].stale


def test_strongest_age_support_and_ties_are_order_independent() -> None:
    old = ReportAge('old', (NOW - timedelta(days=30)).isoformat(), 30)
    fresh = ReportAge('fresh', (NOW - timedelta(days=15)).isoformat(), 30)
    tied = replace(fresh, report_id='a-tie')
    first = indicator_age((old, fresh, tied), NOW)
    assert first == indicator_age((tied, fresh, old), NOW)
    assert first.age_report_id == 'a-tie'
    assert first.age_weight == 0.707107
    assert first == indicator_age((old, fresh, tied), NOW + timedelta(hours=6))


def test_bad_dates_are_unknown_and_future_dates_do_not_add_age_credit() -> None:
    bad = indicator_age((ReportAge('bad', 'unknown', 30),), NOW)
    assert bad.stale
    assert bad.age_weight == 0
    assert bad.age_days is None
    assert 'Retro-hunt only' in age_guidance(bad)
    future = indicator_age((ReportAge('future', (NOW + timedelta(days=2)).isoformat(), 30),), NOW)
    assert future.age_days == 0
    assert future.age_weight == 1
    naive = indicator_age((ReportAge('naive', '2026-12-12T01:00:00', 30),), NOW.replace(tzinfo=None))
    assert naive.age_days == 0
    assert indicator_age((), NOW).stale
    assert age_fields(None)['age_weight'] is None
    assert 'not assessed' in age_guidance(None)
    with pytest.raises(ValueError, match='half-life'):
        indicator_age((ReportAge('bad-period', NOW.isoformat(), 0),), NOW)


def test_metadata_exports_preserve_existing_sweep_columns_and_honest_dates(db: Session) -> None:
    doc, _ = _source(db, 'Old accepted source', '9.9.9.9', days=30)
    services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    guide = compose(services.guide_data(db, 'G0016', max_tlp='CLEAR', now=NOW), library())
    [value] = sweep_json(guide)['indicators']
    assert value['first_seen'] == value['last_seen'] == doc.created_at
    assert value['observed_first_seen'] is value['observed_last_seen'] is None
    assert value['age_weight'] == 0.5
    assert value['recommended_use'] == 'retro_hunt_only'
    parsed = csv.DictReader(io.StringIO(sweep_csv(guide).split('\n', 1)[1]))
    assert parsed.fieldnames == list(SWEEP_COLUMNS)
    assert parsed.fieldnames[:9] == [
        'kind',
        'value',
        'verdict',
        'verdict_until',
        'first_seen',
        'last_seen',
        'via',
        'tlp',
        'reports',
    ]
    [row] = list(parsed)
    assert row['observed_first_seen'] == row['observed_last_seen'] == ''
    assert row['age_weight'] == '0.5'


def test_hunt_identity_is_stable_within_a_day_and_changes_when_freshness_changes(db: Session) -> None:
    doc, _ = _source(db, 'Past accepted source', '9.9.9.9', days=29)
    services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    first = services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW)
    same = services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW + timedelta(seconds=30))
    next_day = services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW + timedelta(days=1))
    assert first.content_hash == same.content_hash != next_day.content_hash
    assert 'Activity window: unknown' in text(first)
    assert '(dates added)' in text(first)
    assert 'Retro-hunt only' not in text(first)
    assert 'Retro-hunt only' in text(next_day)
    assert asdict(first)['schema_version'] == asdict(same)['schema_version']


def test_saved_package_diff_tracks_age_facts_without_rewriting_old_captures(db: Session) -> None:
    """Regression: indicator membership alone must not hide a changed freshness or source policy."""
    from insight.models import HuntGuideSnapshot

    doc, _ = _source(db, 'Snapshot source', '9.9.9.9', days=29)
    services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    package = services.create_hunt_package_from_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW)
    captured = db.scalars(select(HuntGuideSnapshot)).one()
    original = captured.payload
    same = services.get_hunt_guide_changes(db, package.id, max_tlp='CLEAR', now=NOW + timedelta(seconds=30))
    assert not same.content_changed
    later = services.get_hunt_guide_changes(db, package.id, max_tlp='CLEAR', now=NOW + timedelta(days=1))
    assert later.content_changed
    delta = next(item for item in later.deltas if item.kind == 'indicators')
    assert len(delta.added) == len(delta.removed) == 1
    assert delta.added[0].id == delta.removed[0].id
    assert delta.added[0].digest != delta.removed[0].digest
    assert captured.payload == original


def test_changed_source_policy_updates_hash_and_indicator_diff_on_the_same_day(db: Session) -> None:
    doc, _ = _source(db, 'Source policy', '9.9.9.9', days=7)
    services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    package = services.create_hunt_package_from_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW)
    first = services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW)
    services.rate_source(
        db, SourceRatingInput(source_name=doc.source_name, reliability='A', half_life_days=7)
    )
    changed = services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW)
    assert changed.content_hash != first.content_hash
    assert 'half-life: 7 days' in text(changed)
    assert 'Retro-hunt only' in text(changed)
    differences = services.get_hunt_guide_changes(db, package.id, max_tlp='CLEAR', now=NOW)
    delta = next(item for item in differences.deltas if item.kind == 'indicators')
    assert len(delta.added) == len(delta.removed) == 1


@pytest.mark.parametrize('kind', ['hunt', 'legacy'])
@pytest.mark.parametrize('changed_tlp', ['AMBER', 'RED'])
def test_changed_source_label_refuses_the_whole_guide_even_if_exclusion_removes_its_rows(
    db: Session, monkeypatch: pytest.MonkeyPatch, kind: str, changed_tlp: str
) -> None:
    """Regression: a freshly restricted exclusion-only source left a stale CLEAR guide/report label."""
    doc, _ = _source(db, 'Restricted context', 'Candidate 9.9.9.9\nUnrelated IPs\n9.9.9.9')
    services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    real = guide_service._sweep_sources

    def changed(
        session: Session, reports: list[ReportRef], max_tlp: str | None
    ) -> tuple[dict[str, ReportRef], dict[str, SourceExclusions], dict[str, str]]:
        doc.tlp = changed_tlp
        return real(session, reports, max_tlp)

    monkeypatch.setattr(guide_service, '_sweep_sources', changed)
    if kind == 'hunt':
        with pytest.raises(LookupError, match='Guide source not found'):
            services.hunt_guide(db, 'actor', 'G0016', max_tlp='AMBER', now=NOW)
    else:
        with pytest.raises(LookupError, match='Guide source not found'):
            services.guide_data(db, 'G0016', max_tlp='AMBER', now=NOW)


def test_a_superseded_source_cannot_survive_in_the_hunt_report_projection(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    doc, _ = _source(db, 'Current context', '9.9.9.9')
    services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    real = guide_service._sweep_sources

    def changed(
        session: Session, reports: list[ReportRef], max_tlp: str | None
    ) -> tuple[dict[str, ReportRef], dict[str, SourceExclusions], dict[str, str]]:
        doc.is_current = False
        return real(session, reports, max_tlp)

    monkeypatch.setattr(guide_service, '_sweep_sources', changed)
    with pytest.raises(LookupError, match='Guide source not found'):
        services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR', now=NOW)


def test_excluded_verdict_labels_remain_in_legacy_guides_without_affecting_lower_readers(db: Session) -> None:
    doc, _ = _source(db, 'Accepted context', '9.9.9.9')
    services.link_report(db, 'G0016', ActorLinkInput(document_id=doc.id))
    entity = db.scalars(select(Entity).where(Entity.value == '9.9.9.9')).one()
    services.assess_entity(db, entity.id, AssessmentInput(verdict='benign', reason='Test', tlp='AMBER'))
    restricted = services.guide_data(db, 'G0016', max_tlp='AMBER', now=NOW)
    assert restricted.tlp == 'AMBER'
    assert restricted.sweep == ()
    public = services.guide_data(db, 'G0016', max_tlp='CLEAR', now=NOW)
    assert public.tlp == 'CLEAR'
    assert len(public.sweep) == 1
