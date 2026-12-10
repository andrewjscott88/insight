"""Source linking is an explicit HUNTING action, rechecked after the dialog is opened."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from nicegui.testing.user import User
from sqlalchemy import select
from tests.conftest import add_person, sign_in_as

from insight import services
from insight.hunt_guide_sources import source_line
from insight.models import ActorDocument, AuditEvent, Document
from insight.schemas import DocumentInput
from insight.threat_library import library

from .hunt_downloads import eventually
from .test_threat_hunt import choose
from .test_workspace import record_navigation

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings(request: pytest.FixtureRequest) -> dict[str, Any]:
    return getattr(request, 'param', {})


def source_report(env: SimpleNamespace) -> str:
    with env.app.state.session_factory.begin() as db:
        doc, _ = services.ingest(
            db,
            DocumentInput(
                title='Imported catalog source',
                body='Publisher text stays in the report.',
                source_name='Test publisher',
                source_url=library().groups['G0016'].references[0].url,
                tlp='GREEN',
            ),
        )
        return doc.id


async def actor_guide(user: User) -> None:
    await choose(user, 'hunt-guide-kind', 'actor')
    await choose(user, 'hunt-guide-subject', 'G0016')
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see('Catalog sources')
    await user.should_see('Not linked in this instance')


async def open_link(user: User, document_id: str) -> None:
    await actor_guide(user)
    await user.should_see(marker='hunt-source-link-1')
    user.find(marker='hunt-source-link-1').click()
    await choose(user, 'hunt-source-report', document_id)
    await user.should_see(marker='hunt-source-confirm')


async def test_analyst_confirms_source_link_and_preview_rebuilds(ui_env: SimpleNamespace) -> None:
    document_id = source_report(ui_env)
    person = add_person(ui_env.app, 'analyst')
    sign_in_as(ui_env.app, ui_env.client, person)
    user = User(ui_env.client)
    await user.open('/')
    await open_link(user, document_id)
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(ActorDocument)) is None
    user.find(marker='hunt-source-confirm').click()
    await user.should_see('Source linked to the selected report.')
    await user.should_see('Linked to a current report in this instance.')
    with ui_env.app.state.session_factory() as db:
        link = db.scalars(select(ActorDocument)).one()
        assert (link.group_ref, link.document_id, link.tlp) == ('G0016', document_id, 'GREEN')
        event = db.scalars(select(AuditEvent).where(AuditEvent.action == 'hunt.source.link')).one()
        assert event.actor == f'user:{person}'
    with user.scope(marker='hunt-guide-preview'):
        await user.should_see('Imported catalog source')
        await user.should_not_see(marker='hunt-source-link-1')


async def test_no_matching_report_explains_the_existing_import_step(user: User) -> None:
    await actor_guide(user)
    await user.should_see(marker='hunt-source-link-1')
    user.find(marker='hunt-source-link-1').click()
    await user.should_see('Use Import Intel to add the report')
    await user.should_not_see(marker='hunt-source-confirm')


async def test_viewer_reads_sources_without_a_link_control(ui_env: SimpleNamespace) -> None:
    person = add_person(ui_env.app, 'viewer')
    sign_in_as(ui_env.app, ui_env.client, person)
    user = User(ui_env.client)
    await user.open('/')
    await actor_guide(user)
    await user.should_not_see(marker='hunt-source-link-1')
    await user.should_not_see('Link this source')


async def test_revoked_session_cannot_confirm_a_source_link(
    user: User, ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    document_id = source_report(ui_env)
    await open_link(user, document_id)
    navigation = record_navigation(user, monkeypatch)
    with ui_env.app.state.session_factory.begin() as db:
        services.end_all_operator_sessions(db)
    user.find(marker='hunt-source-confirm').click()
    await eventually(lambda: bool(navigation), 'revoked source link redirects')
    assert navigation[0][0] == '/login'
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(ActorDocument)) is None


async def test_demoted_analyst_cannot_confirm_a_source_link(
    ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    document_id = source_report(ui_env)
    person = add_person(ui_env.app, 'analyst')
    sign_in_as(ui_env.app, ui_env.client, person)
    user = User(ui_env.client)
    await user.open('/')
    await open_link(user, document_id)
    navigation = record_navigation(user, monkeypatch)
    with ui_env.app.state.session_factory.begin() as db:
        services.set_user_role(db, person, 'viewer')
    user.find(marker='hunt-source-confirm').click()
    await eventually(lambda: bool(navigation), 'role change revokes the source-link session')
    assert navigation[0][0] == '/login'
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(ActorDocument)) is None
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == 'hunt.source.link')) is None


@pytest.mark.parametrize('ui_settings', [{'public_view': True, 'max_tlp': 'CLEAR'}], indirect=True)
async def test_public_guide_reads_catalog_sources_without_writes(ui_env: SimpleNamespace) -> None:
    user = User(ui_env.client)
    await user.open('/')
    await actor_guide(user)
    await user.should_not_see('Link this source')
    await user.should_not_see(marker='hunt-source-link-1')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(ActorDocument)) is None
        assert db.scalar(select(AuditEvent)) is None


async def test_preview_does_not_restore_omitted_or_shortened_source_rows(
    user: User, ui_env: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    with ui_env.app.state.session_factory() as db:
        guide = services.hunt_guide(db, 'actor', 'G0016', max_tlp='CLEAR')
    source = guide.catalog_sources[1]
    shortened = source_line(source)[:100].rstrip() + ' [text shortened]'
    guide = replace(
        guide,
        sections=tuple(
            replace(section, lines=(shortened,)) if section.title == 'Catalog sources' else section
            for section in guide.sections
        ),
    )
    monkeypatch.setattr(services, 'hunt_guide', lambda *args, **kwargs: guide)
    await choose(user, 'hunt-guide-kind', 'actor')
    await choose(user, 'hunt-guide-subject', 'G0016')
    await user.should_see(marker='hunt-guide-build')
    user.find(marker='hunt-guide-build').click()
    await user.should_see(shortened)
    await user.should_not_see(source.url)
    await user.should_not_see('Link this source')


@pytest.mark.parametrize('change', ['ceiling', 'revision'])
async def test_confirm_rechecks_current_report_and_instance_ceiling(
    user: User, ui_env: SimpleNamespace, change: str
) -> None:
    document_id = source_report(ui_env)
    await open_link(user, document_id)
    if change == 'ceiling':
        ui_env.app.state.settings = replace(ui_env.app.state.settings, max_tlp='CLEAR')
    else:
        with ui_env.app.state.session_factory.begin() as db:
            doc = db.get(Document, document_id)
            assert doc is not None
            doc.is_current = False
    user.find(marker='hunt-source-confirm').click()
    await user.should_see('This source or report is no longer available.')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(ActorDocument)) is None
