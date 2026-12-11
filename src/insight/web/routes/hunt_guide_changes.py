"""Package-scoped guide comparisons; hashes are preconditions and never credentials."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response

from ... import services
from ...models import SessionFactory
from ...schemas import HuntGuideReviewInput, HuntGuideSaveInput
from ..auth import AuthDependency, acting, reader_limit
from .hunt_packages import _row


@contextmanager
def _errors() -> Iterator[None]:
    try:
        yield
    except LookupError as exc:
        raise HTTPException(
            404, 'Saved guide comparison is unavailable', headers={'Cache-Control': 'no-store'}
        ) from exc
    except services.TlpNotPermitted as exc:
        raise HTTPException(403, str(exc), headers={'Cache-Control': 'no-store'}) from exc
    except services.HuntPackageConflict as exc:
        raise HTTPException(409, str(exc), headers={'Cache-Control': 'no-store'}) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc), headers={'Cache-Control': 'no-store'}) from exc


def _register_hunt_guide_change_routes(
    app: FastAPI, sessions: SessionFactory, require_auth: AuthDependency
) -> None:
    router = APIRouter(dependencies=[Depends(require_auth)])

    def limit(request: Request, response: Response) -> str | None:
        response.headers['Cache-Control'] = 'no-store'
        return services.stricter_limit(reader_limit(request), app.state.settings.max_tlp)

    @router.post('/api/hunt-packages/from-guide', status_code=201)
    def save(request: Request, response: Response, payload: HuntGuideSaveInput) -> dict[str, Any]:
        ceiling = limit(request, response)
        with _errors(), acting(sessions, request) as db:
            package = services.create_hunt_package_from_guide(
                db, payload.kind, payload.ref, expected_hash=payload.expected_hash, max_tlp=ceiling
            )
            return _row(package)

    @router.get('/api/hunt-packages/{package_id}/guide-changes')
    def changes(request: Request, response: Response, package_id: str) -> dict[str, Any]:
        ceiling = limit(request, response)
        with _errors(), sessions() as db:
            return services.get_hunt_guide_changes(db, package_id, max_tlp=ceiling).model_dump(mode='json')

    @router.get('/api/hunt-packages/{package_id}/guide-changes/compare')
    def compare(
        request: Request,
        response: Response,
        package_id: str,
        from_hash: Annotated[str, Query(pattern=r'^[0-9a-f]{64}$')],
        to_hash: Annotated[str, Query(pattern=r'^[0-9a-f]{64}$')],
    ) -> dict[str, Any]:
        ceiling = limit(request, response)
        with _errors(), sessions() as db:
            return services.compare_hunt_guide_hashes(
                db, package_id, from_hash, to_hash, max_tlp=ceiling
            ).model_dump(mode='json')

    @router.post('/api/hunt-packages/{package_id}/guide-reviews', status_code=201)
    def review(
        request: Request,
        response: Response,
        package_id: str,
        payload: HuntGuideReviewInput,
    ) -> dict[str, Any]:
        ceiling = limit(request, response)
        with _errors(), acting(sessions, request) as db:
            return services.review_hunt_guide(db, package_id, payload, max_tlp=ceiling).model_dump(
                mode='json'
            )

    app.include_router(router)
