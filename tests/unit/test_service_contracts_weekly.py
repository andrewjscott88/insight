"""Service contracts that also need direct coverage outside the workspace UI."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from insight import services
from insight.models import Alert, Enrichment, User
from insight.schemas import DocumentInput, RuleInput, RuleLinkInput

NOW = datetime(2026, 12, 20, 11, 30, tzinfo=UTC)
ISSUER = 'https://idp.example.org'


def test_operator_session_requires_the_current_binding_and_expires_at_the_deadline(db: Session) -> None:
    session = services.start_operator_session(db, binding='original', at=NOW)
    expiry = NOW + timedelta(hours=8)
    assert services.operator_session_valid(db, session, binding='original', at=expiry - timedelta(seconds=1))
    assert not services.operator_session_valid(db, session, binding='changed', at=NOW)
    assert not services.operator_session_valid(db, 'unknown', binding='original', at=NOW)
    assert not services.operator_session_valid(db, session, binding='original', at=expiry)


def test_global_sign_out_revokes_both_kinds_of_session_and_audits_the_count(db: Session) -> None:
    analyst = User(issuer=ISSUER, subject='analyst', role='analyst')
    db.add(analyst)
    db.flush()
    sessions = [
        services.start_operator_session(db, binding='test', at=NOW, user_id=owner)
        for owner in (None, analyst.id, analyst.id)
    ]
    for session in sessions:
        assert services.operator_session_valid(db, session, binding='test', at=NOW)

    services.set_actor(db, 'cli')
    assert services.end_all_operator_sessions(db) == 3
    for session in sessions:
        assert not services.operator_session_valid(db, session, binding='test', at=NOW)
    [event] = services.audit_events(db)
    assert (event.actor, event.action, event.object_id) == ('cli', 'session.end_all', 'everyone')
    assert event.detail == '3 session(s) ended'
    assert services.end_all_operator_sessions(db) == 0
    assert sorted(e.detail for e in services.audit_events(db)) == ['0 session(s) ended', '3 session(s) ended']


def test_user_labels_return_only_requested_people_with_provider_fallbacks(db: Session) -> None:
    named = User(issuer=ISSUER, subject='one', display_name='A. Reader', email='one@example.org')
    unnamed = User(issuer=ISSUER, subject='two')
    other = User(issuer=ISSUER, subject='three', email='private@example.org')
    db.add_all([named, unnamed, other])
    db.flush()

    assert services.user_labels(db, []) == {}
    requested = iter([named.id, '', unnamed.id, named.id, 'missing'])
    assert services.user_labels(db, requested) == {
        named.id: 'A. Reader <one@example.org>',
        unnamed.id: 'two',
    }


def test_recent_alerts_join_the_right_target_and_break_timestamp_ties_before_limiting(db: Session) -> None:
    desk = services.add_target(db, name='Desk', style='email', address='desk@example.org')
    team = services.add_target(db, name='Team', style='email', address='team@example.org')
    # A newer pair has smaller IDs than the older pair. Within each pair, the larger ID comes first.
    for index in range(22):
        db.add(
            Alert(
                id=f'alert-{index:02}',
                target_id=team.id if index % 2 else desk.id,
                dedupe_key=f'test-{index}',
                subject='Example',
                trigger='test',
                created_at=services.stamp(NOW - timedelta(minutes=index // 2)),
            )
        )
    assert len(services.recent_alerts(db)) == 20
    assert [(row.id, name) for row, name in services.recent_alerts(db, limit=3)] == [
        ('alert-01', 'Team'),
        ('alert-00', 'Desk'),
        ('alert-03', 'Team'),
    ]


def test_cached_enrichments_are_specific_to_one_cve_and_ordered_by_provider(db: Session) -> None:
    cve = 'CVE-2026-10001'
    nvd = Enrichment(cve=cve, provider='nvd', payload='{}')
    epss = Enrichment(cve=cve, provider='epss', payload='{}')
    other = Enrichment(cve='CVE-2026-10002', provider='epss', payload='{}')
    db.add_all([nvd, other, epss])
    assert services.cached_enrichments(db, cve) == [epss, nvd]
    assert services.cached_enrichments(db, 'CVE-2026-10003') == []


def test_rule_links_filter_both_rules_and_reports_at_the_readers_ceiling(db: Session) -> None:
    report, _ = services.ingest(
        db, DocumentInput(title='Private', body='Example report.', source_name='Fixture', tlp='AMBER')
    )
    public = services.add_rule(
        db, RuleInput(kind='sigma', name='One', body='title: One\ndetection: {}', tlp='CLEAR')
    )
    private = services.add_rule(
        db, RuleInput(kind='sigma', name='Two', body='title: Two\ndetection: {}', tlp='AMBER')
    )
    cve = RuleLinkInput(target_kind='cve', target_id='CVE-2026-10001')
    services.link_rule(db, public.id, RuleLinkInput(target_kind='document', target_id=report.id))
    services.link_rule(db, public.id, cve)
    services.link_rule(db, private.id, cve)
    ids = [public.id, private.id, 'missing']
    assert services.rule_links(db, ids, max_tlp='CLEAR') == {
        public.id: [('cve', cve.target_id)],
        private.id: [],
        'missing': [],
    }
    assert services.rule_links(db, ids, max_tlp='AMBER') == {
        public.id: [('cve', cve.target_id), ('document', report.id)],
        private.id: [('cve', cve.target_id)],
        'missing': [],
    }
