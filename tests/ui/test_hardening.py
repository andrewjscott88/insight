"""The admin's start-up warning and self-check link are hidden from other readers."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from nicegui.testing import User
from tests.conftest import add_person, sign_in_as
from tests.ui.conftest import sign_in

pytestmark = pytest.mark.ui


async def test_settings_shows_an_explicit_hardening_opt_out(ui_env: SimpleNamespace) -> None:
    ui_env.app.state.settings = replace(ui_env.app.state.settings, require_hardened=False)
    await sign_in(ui_env.client)
    user = User(ui_env.client)
    await user.open('/')
    await user.should_see('Settings')
    user.find('Settings').click()
    await user.should_see('Start-up self-check')
    await user.should_see('Start-up hardening checks were set to off.')
    await user.should_see('Review the start-up checks')


@pytest.mark.parametrize('role', ['viewer', 'analyst'])
async def test_other_roles_do_not_see_startup_settings(ui_env: SimpleNamespace, role: str) -> None:
    sign_in_as(ui_env.app, ui_env.client, add_person(ui_env.app, role, email=f'{role}@example.org'))
    user = User(ui_env.client)
    await user.open('/')
    await user.should_see('Settings')
    user.find('Settings').click()
    await user.should_not_see('Start-up self-check')
