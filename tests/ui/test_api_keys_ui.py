"""The Settings inventory shows safe metadata to admins and rechecks every activity callback."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from nicegui.testing.user import User
from tests.ui.test_people_ui import open_as

from insight import services

pytestmark = pytest.mark.ui


async def test_settings_shows_each_key_and_its_audit_trail(ui_env: SimpleNamespace, user: User) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        services.set_actor(db, 'cli')
        key, token = services.create_api_key(
            db,
            name='SIEM connector',
            owner_kind='service',
            owner='test sensor',
            scopes=['taxii'],
            source_networks=['192.0.2.0/24'],
            max_tlp='GREEN',
        )
        services.verify_api_key(db, token, '192.0.2.8')
        services.create_api_key(db, name='Outside reader', scopes=['mcp'])
        key_id, digest = key.key_id, key.token_hash
    await user.open('/')
    await user.should_see('Settings')
    user.find('Settings').click()
    await user.should_see('SIEM connector')
    await user.should_see('Outside reader')
    await user.should_see('Scopes: taxii')
    await user.should_see('TLP ceiling: GREEN')
    await user.should_see('Source IPs: 192.0.2.0/24')
    await user.should_not_see(token)
    await user.should_not_see(digest)
    await user.should_see(marker=f'api-key-activity-{key_id}')
    user.find(marker=f'api-key-activity-{key_id}').click()
    await user.should_see('Activity for SIEM connector')
    await user.should_see('api_key.create')
    await user.should_see('api_key.use')


@pytest.mark.parametrize('role', ['viewer', 'analyst'])
async def test_other_roles_never_see_key_metadata(ui_env: SimpleNamespace, role: str) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        services.create_api_key(db, name='Private key label', scopes=['taxii'])
    user, _ = await open_as(ui_env, role)
    await user.should_see('Settings')
    user.find('Settings').click()
    await user.should_not_see(marker='api-keys')
    await user.should_not_see('Private key label')


async def test_stale_session_cannot_open_key_activity(ui_env: SimpleNamespace, user: User) -> None:
    with ui_env.app.state.session_factory.begin() as db:
        key, _ = services.create_api_key(db, name='Private key label', scopes=['taxii'])
        key_id = key.key_id
    await user.open('/')
    await user.should_see('Settings')
    user.find('Settings').click()
    await user.should_see(marker=f'api-key-activity-{key_id}')
    with ui_env.app.state.session_factory.begin() as db:
        services.end_all_operator_sessions(db)
    user.find(marker=f'api-key-activity-{key_id}').click()
    await user.should_not_see('Activity for Private key label')
