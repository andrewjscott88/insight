"""Read-only start-up check for a signed-in administrator (ADR 0055)."""

from __future__ import annotations

from fastapi import Depends, FastAPI, Request
from starlette.responses import Response
from starlette.templating import Jinja2Templates

from ...hardening import hardening_checks
from ..auth import AuthDependency


def _register_hardening_routes(
    app: FastAPI, templates: Jinja2Templates, require_auth: AuthDependency
) -> None:
    @app.get('/settings/self-check', dependencies=[Depends(require_auth)])
    def self_check(request: Request) -> Response:
        settings = app.state.settings
        return templates.TemplateResponse(
            request=request,
            name='self_check.html',
            context={
                'gaps': hardening_checks(settings),
                'disabled': settings.require_hardened is False,
                'required': settings.hardening_required,
            },
        )
