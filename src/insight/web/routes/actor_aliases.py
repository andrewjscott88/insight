"""Read sourced alias candidates and record explicit, revision-checked analyst reviews."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request

from ... import services
from ...models import SessionFactory
from ...schemas import ActorAliasDecisionInput
from ..auth import AuthDependency, acting, reader_limit
from .threats import write_limit


def _register_actor_alias_routes(
    app: FastAPI, sessions: SessionFactory, require_auth: AuthDependency
) -> None:
    @app.get('/api/actors/{ref}/alias-candidates', dependencies=[Depends(require_auth)])
    def candidates(request: Request, ref: str) -> dict[str, Any]:
        with sessions() as db:
            try:
                rows = services.actor_alias_candidates(db, ref, max_tlp=reader_limit(request))
            except LookupError as exc:
                raise HTTPException(404, 'Catalog group not found') from exc
        return {'candidates': [asdict(row) for row in rows]}

    @app.post('/api/actors/{ref}/alias-candidates/{candidate_id}', dependencies=[Depends(require_auth)])
    def review(
        request: Request, ref: str, candidate_id: str, payload: ActorAliasDecisionInput
    ) -> dict[str, Any]:
        try:
            with acting(sessions, request) as db:
                row = services.record_actor_alias_decision(
                    db, ref, candidate_id, payload, max_tlp=write_limit(app, request)
                )
                return asdict(row)
        except LookupError as exc:
            raise HTTPException(404, 'Alias candidate not found') from exc
        except services.AliasDecisionConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        except services.TlpNotPermitted as exc:
            raise HTTPException(403, str(exc)) from exc
