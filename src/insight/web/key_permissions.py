"""The API-key scope matrix layered on the existing route and role controls (ADR 0053)."""

from __future__ import annotations

from types import MappingProxyType
from typing import Final

from ..permissions import MINIMUM_ROLE, Permission
from .boundary import SAFE_METHODS, SESSION_ONLY_ROUTES, SESSION_ONLY_WRITE_PREFIXES
from .route_permissions import ROUTE_PERMISSIONS


def _scopes(method: str, path: str, permission: Permission) -> frozenset[str]:
    if path in SESSION_ONLY_ROUTES or MINIMUM_ROLE[permission] == 'admin':
        return frozenset()  # No key administers people or replaces an existing browser-only action.
    if method not in SAFE_METHODS and path.startswith(SESSION_ONLY_WRITE_PREFIXES):
        return frozenset()
    if (method, path) == ('POST', '/mcp'):
        return frozenset({'mcp'})
    if method in ('GET', 'HEAD'):
        if path.startswith('/taxii2/'):
            return frozenset({'taxii'})
        if path == '/api/iocs/blocklist':
            return frozenset({'read-blocklist'})
        if path == '/api/sightings':
            return frozenset({'read-feedback'})
        if path == '/api/audit':
            return frozenset({'admin'})
        return frozenset({'read-intel'})
    if (method, path) == ('POST', '/api/sightings'):
        return frozenset({'write-sightings', 'admin'})
    return frozenset({'admin'})


# The route's existing permission is mandatory. An unregistered route can never get a scope by prefix.
KEY_SCOPE_MATRIX: Final = MappingProxyType(
    {route: _scopes(*route, permission) for route, permission in ROUTE_PERMISSIONS.items()}
)


def key_scope_allows(method: str, template: object, scopes: frozenset[str]) -> bool:
    """A matching scope is necessary, never sufficient to bypass a role, TLP or browser-only check."""
    if not isinstance(template, str):
        return False
    required = KEY_SCOPE_MATRIX.get(('GET' if method == 'HEAD' else method, template), frozenset())
    return bool(required & scopes)
