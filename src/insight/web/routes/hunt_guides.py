"""Read-only, authenticated hunt guide previews and downloads (ADR 0041)."""

from __future__ import annotations

import re
from dataclasses import asdict
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import Response

from ... import services
from ...hunt_guide import to_markdown, to_pdf
from ...hunt_guide_payload import legacy_payload, to_document
from ...hunt_guide_schema import document_schema
from ...models import SessionFactory
from ..auth import AuthDependency, acting, reader_limit


def _register_hunt_guide_routes(app: FastAPI, sessions: SessionFactory, require_auth: AuthDependency) -> None:
    router = APIRouter(dependencies=[Depends(require_auth)])

    @router.get('/api/hunt-guides')
    def choices(
        request: Request,
        kind: Annotated[str | None, Query(max_length=20)] = None,
        q: Annotated[str, Query(max_length=120)] = '',
    ) -> dict[str, list[tuple[str, str]]]:
        limit = services.stricter_limit(reader_limit(request), app.state.settings.max_tlp)
        with sessions() as db:
            try:
                return services.hunt_guide_choices(db, max_tlp=limit, kind=kind, q=q)
            except LookupError as exc:
                raise HTTPException(404, 'Hunt guide choice not found') from exc

    @router.get('/api/hunt-guides/schema')
    def schema() -> dict[str, Any]:
        return document_schema()

    @router.get('/api/hunt-guides/{kind}/{ref}/coverage')
    def coverage(
        request: Request,
        response: Response,
        kind: Annotated[str, Path(max_length=20)],
        ref: Annotated[str, Path(max_length=128)],
        offset: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=100)] = 50,
        expected_hash: Annotated[str | None, Query(pattern=r'^[0-9a-f]{64}$')] = None,
    ) -> dict[str, Any]:
        ceiling = services.stricter_limit(reader_limit(request), app.state.settings.max_tlp)
        with sessions() as db:
            try:
                found = services.hunt_guide_coverage(
                    db, kind, ref, max_tlp=ceiling, offset=offset, limit=limit
                )
            except LookupError as exc:
                raise HTTPException(404, 'Hunt guide choice not found') from exc
        if expected_hash is not None and expected_hash != found.content_hash:
            raise HTTPException(
                409,
                {
                    'message': 'The guide changed. Start again from its first page.',
                    'current_hash': found.content_hash,
                },
                headers={'Cache-Control': 'no-store'},
            )
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Insight-Guide-Hash'] = found.content_hash
        return asdict(found)

    @router.get('/api/hunt-guides/{kind}/{ref}', response_model=None)
    def guide(
        request: Request,
        response: Response,
        kind: Annotated[str, Path(max_length=20)],
        ref: Annotated[str, Path(max_length=128)],
        format: Literal['json', 'md', 'pdf'] = 'json',
        version: Annotated[int, Query(ge=1, le=2)] = 2,
        expected_hash: Annotated[str | None, Query(pattern=r'^[0-9a-f]{64}$')] = None,
    ) -> dict[str, Any] | Response:
        if version == 1 and format != 'json':
            raise HTTPException(422, 'Version 1 is available only as JSON; use version 2 for downloads.')
        limit = services.stricter_limit(reader_limit(request), app.state.settings.max_tlp)
        with acting(sessions, request) as db:
            try:
                found = services.hunt_guide(db, kind, ref, max_tlp=limit)
            except LookupError as exc:
                raise HTTPException(404, 'Hunt guide choice not found') from exc
            payload = legacy_payload(found) if version == 1 else to_document(found).model_dump(mode='json')
            current_hash = str(payload['content_hash'])
            if expected_hash is not None and expected_hash != current_hash:
                raise HTTPException(
                    409,
                    {
                        'message': 'The guide changed. Review its current JSON before downloading.',
                        'current_hash': current_hash,
                    },
                    headers={'Cache-Control': 'no-store'},
                )
            services.audit(db, 'hunt.guide', found.ref, f'{found.kind}; {format}; TLP:{found.tlp}')
        if format == 'json':
            response.headers['Cache-Control'] = 'no-store'
            response.headers['X-Insight-Guide-Hash'] = current_hash
            return payload
        filename = re.sub(r'[^a-zA-Z0-9_-]', '-', f'hunt-guide-{found.kind}-{found.ref}')
        return Response(
            to_pdf(found) if format == 'pdf' else to_markdown(found),
            media_type='application/pdf' if format == 'pdf' else 'text/markdown',
            headers={
                'Content-Disposition': f'attachment; filename="{filename}.{format}"',
                'Cache-Control': 'no-store',
                'X-Insight-Guide-Hash': found.content_hash,
            },
        )

    app.include_router(router)
