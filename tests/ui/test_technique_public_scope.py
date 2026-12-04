"""A public investigation cannot reveal technique counts from restricted reports."""

from types import SimpleNamespace
from typing import Any

import pytest
from nicegui import ui
from nicegui.testing.user import User
from sqlalchemy import func, select

from insight import services
from insight.models import AuditEvent
from insight.schemas import DocumentInput
from insight.ui.workspace import Workspace

pytestmark = pytest.mark.ui


@pytest.fixture
def ui_settings() -> dict[str, Any]:
    return {'max_tlp': 'AMBER'}


async def test_reader_technique_counts_and_pivots_use_clear_scope(
    ui_env: SimpleNamespace, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: a permissive instance must not expose counts or titles above the caller's limit."""
    monkeypatch.setattr(Workspace, 'reader_limit', property(lambda self: 'CLEAR'))
    with ui_env.app.state.session_factory.begin() as db:
        for title, body, tlp in (
            ('Public technique report', 'Observed PowerShell T1059.001.', 'CLEAR'),
            ('Private technique report', 'Observed PowerShell T1059.001 and T1486.', 'AMBER'),
        ):
            services.ingest(db, DocumentInput(title=title, body=body, source_name='Fixture', tlp=tlp))
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    visitor = user
    await visitor.open('/')
    await visitor.should_see('T1059.001 · Command and Scripting Interpreter: PowerShell · 1 report(s)')
    await visitor.should_not_see('T1486 · Data Encrypted for Impact · 1 report(s)')
    visitor.find(
        kind=ui.expansion, content='T1059.001 · Command and Scripting Interpreter: PowerShell'
    ).elements.pop().open()
    await visitor.should_see('Public technique report · TLP:CLEAR')
    await visitor.should_not_see('Private technique report')
    with ui_env.app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before
