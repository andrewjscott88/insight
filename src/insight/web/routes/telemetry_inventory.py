"""Metadata-only telemetry inventory. Reads and writes share the caller and instance TLP ceiling."""

from __future__ import annotations

from collections.abc import Callable, Coroutine, Iterator
from contextlib import contextmanager
from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute

from ... import services
from ...models import SessionFactory
from ...schemas import (
    TelemetryBackendInput,
    TelemetryBackendUpdate,
    TelemetryEnvironmentInput,
    TelemetryEnvironmentUpdate,
    TelemetrySourceInput,
    TelemetrySourceUpdate,
)
from ...telemetry_yaml import MAX_TELEMETRY_YAML_BYTES, parse_telemetry_yaml
from ..auth import AuthDependency, acting
from .threats import write_limit


class _InventoryRoute(APIRoute):
    """Keep rejected field names and values out of FastAPI's validation response."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError:
                raise HTTPException(422, 'Invalid telemetry inventory data') from None

        return handle


@contextmanager
def _errors() -> Iterator[None]:
    try:
        yield
    except LookupError:
        raise HTTPException(404, 'Telemetry inventory entry not found') from None
    except services.TlpNotPermitted:
        raise HTTPException(403, 'Telemetry label exceeds the permitted sharing level') from None
    except ValueError:
        raise HTTPException(422, 'Invalid telemetry inventory data') from None


async def _yaml_body(request: Request) -> bytes:
    if request.headers.get('content-type', '').partition(';')[0].strip().lower() != 'application/yaml':
        raise HTTPException(415, 'Send the inventory as UTF-8 application/yaml')
    # The inventory limit is smaller than the general body limit. Count actual bytes, even for chunks.
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_TELEMETRY_YAML_BYTES:
            raise HTTPException(413, 'Telemetry inventory file is too large')
        data.extend(chunk)
    return bytes(data)


def _register_telemetry_inventory_routes(
    app: FastAPI, sessions: SessionFactory, require_auth: AuthDependency
) -> None:
    router = APIRouter(
        prefix='/api/telemetry', dependencies=[Depends(require_auth)], route_class=_InventoryRoute
    )

    @router.get('/environments')
    def environments(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=200)] = 100,
        offset: Annotated[int, Query(ge=0, le=2**31 - 1)] = 0,
    ) -> dict[str, Any]:
        with _errors(), sessions() as db:
            found = services.list_telemetry_environments(
                db, max_tlp=write_limit(app, request), limit=limit, offset=offset
            )
            return {'environments': found}

    @router.get('/environments/{environment_id}')
    def detail(request: Request, environment_id: str) -> dict[str, Any]:
        with _errors(), sessions() as db:
            return services.get_telemetry_environment(db, environment_id, max_tlp=write_limit(app, request))

    @router.post('/environments', status_code=201)
    def create(request: Request, payload: TelemetryEnvironmentInput) -> dict[str, Any]:
        with _errors(), acting(sessions, request) as db:
            return services.create_telemetry_environment(db, payload, max_tlp=write_limit(app, request))

    @router.post(
        '/import',
        status_code=201,
        openapi_extra={
            'requestBody': {
                'required': True,
                'content': {'application/yaml': {'schema': {'type': 'string'}}},
            }
        },
    )
    def import_yaml(request: Request, data: Annotated[bytes, Depends(_yaml_body)]) -> dict[str, Any]:
        with _errors():
            payload = parse_telemetry_yaml(data)
        return create(request, payload)

    @router.patch('/environments/{environment_id}')
    def update(request: Request, environment_id: str, payload: TelemetryEnvironmentUpdate) -> dict[str, Any]:
        with _errors(), acting(sessions, request) as db:
            return services.update_telemetry_environment(
                db, environment_id, payload, max_tlp=write_limit(app, request)
            )

    @router.delete('/environments/{environment_id}')
    def delete(request: Request, environment_id: str) -> dict[str, str]:
        with _errors(), acting(sessions, request) as db:
            services.delete_telemetry_environment(db, environment_id, max_tlp=write_limit(app, request))
        return {'deleted': environment_id}

    @router.post('/environments/{environment_id}/backends', status_code=201)
    def add_backend(request: Request, environment_id: str, payload: TelemetryBackendInput) -> dict[str, Any]:
        with _errors(), acting(sessions, request) as db:
            return services.add_telemetry_backend(
                db, environment_id, payload, max_tlp=write_limit(app, request)
            )

    @router.patch('/environments/{environment_id}/backends/{backend_id}')
    def update_backend(
        request: Request, environment_id: str, backend_id: str, payload: TelemetryBackendUpdate
    ) -> dict[str, Any]:
        with _errors(), acting(sessions, request) as db:
            return services.update_telemetry_backend(
                db, environment_id, backend_id, payload, max_tlp=write_limit(app, request)
            )

    @router.delete('/environments/{environment_id}/backends/{backend_id}')
    def remove_backend(request: Request, environment_id: str, backend_id: str) -> dict[str, str]:
        with _errors(), acting(sessions, request) as db:
            services.remove_telemetry_backend(
                db, environment_id, backend_id, max_tlp=write_limit(app, request)
            )
        return {'removed': backend_id}

    @router.post('/environments/{environment_id}/sources', status_code=201)
    def add_source(request: Request, environment_id: str, payload: TelemetrySourceInput) -> dict[str, Any]:
        with _errors(), acting(sessions, request) as db:
            return services.add_telemetry_source(
                db, environment_id, payload, max_tlp=write_limit(app, request)
            )

    @router.patch('/environments/{environment_id}/sources/{source_id}')
    def update_source(
        request: Request, environment_id: str, source_id: str, payload: TelemetrySourceUpdate
    ) -> dict[str, Any]:
        with _errors(), acting(sessions, request) as db:
            return services.update_telemetry_source(
                db, environment_id, source_id, payload, max_tlp=write_limit(app, request)
            )

    @router.delete('/environments/{environment_id}/sources/{source_id}')
    def remove_source(request: Request, environment_id: str, source_id: str) -> dict[str, str]:
        with _errors(), acting(sessions, request) as db:
            services.remove_telemetry_source(db, environment_id, source_id, max_tlp=write_limit(app, request))
        return {'removed': source_id}

    app.include_router(router)
