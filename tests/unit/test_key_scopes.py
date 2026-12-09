"""Conservative scope and literal source-address rules (ADR 0053)."""

from __future__ import annotations

import pytest

from insight import key_scopes
from insight.permissions import Permission
from insight.web.key_permissions import KEY_SCOPE_MATRIX, key_scope_allows
from insight.web.route_permissions import ROUTE_PERMISSIONS


@pytest.mark.parametrize('scope', key_scopes.SCOPES)
def test_individual_scopes_are_valid(scope: str) -> None:
    assert key_scopes.validate_scopes([scope]) == {scope}


@pytest.mark.parametrize('scopes', [[], ['unknown'], ['mcp', 'admin'], ['mcp', 'write-sightings']])
def test_invalid_and_mixed_mcp_grants_are_refused(scopes: list[str]) -> None:
    with pytest.raises(ValueError, match=r'scope|combined|Invalid|Expecting'):
        key_scopes.validate_scopes(scopes)


@pytest.mark.parametrize('value', ['{}', 'null', '"mcp"', '[1]', '[]', '["unknown"]', '{'])
def test_malformed_stored_scopes_never_become_legacy_access(value: str) -> None:
    with pytest.raises(ValueError, match=r'scope|combined|Invalid|Expecting'):
        key_scopes.scopes_from_json(value)


def test_source_networks_are_canonical_bounded_and_exact() -> None:
    networks = key_scopes.validate_source_networks(['192.0.2.9', '2001:db8::/32', '192.0.2.9/32'])
    assert networks == ('192.0.2.9/32', '2001:db8::/32')
    assert key_scopes.source_allowed(networks, '192.0.2.9')
    assert key_scopes.source_allowed(networks, '2001:db8:1234::1')
    for address in ('192.0.2.8', '2001:db9::1', 'hostname', None, '::ffff:192.0.2.9'):
        assert not key_scopes.source_allowed(networks, address)
    assert key_scopes.source_allowed((), None)
    with pytest.raises(ValueError, match='At most'):
        key_scopes.validate_source_networks(['192.0.2.1'] * 33)


@pytest.mark.parametrize('address', ['', '*', 'localhost', '192.0.2.3/24', '192.0.2.1:80', 'example.org'])
def test_invalid_allowlist_is_an_error_not_an_unrestricted_key(address: str) -> None:
    with pytest.raises(ValueError, match='Invalid source'):
        key_scopes.validate_source_networks([address])


@pytest.mark.parametrize('value', ['{}', 'null', '[1]', '"192.0.2.1"'])
def test_malformed_stored_source_restrictions_fail_closed(value: str) -> None:
    with pytest.raises(ValueError, match=r'scope|combined|Invalid|Expecting'):
        key_scopes.source_networks_from_json(value)


def test_matrix_covers_only_registered_routes_and_preserves_person_controls() -> None:
    assert set(KEY_SCOPE_MATRIX) == set(ROUTE_PERMISSIONS)
    assert not key_scope_allows('GET', '/api/not-registered', frozenset(key_scopes.SCOPES))
    assert not key_scope_allows('GET', None, frozenset(key_scopes.SCOPES))
    assert key_scope_allows('HEAD', '/api/stats', frozenset({'read-intel'}))
    for route, permission in ROUTE_PERMISSIONS.items():
        assert KEY_SCOPE_MATRIX[route] <= set(key_scopes.SCOPES)
        if permission in (Permission.PEOPLE, Permission.API_KEYS, Permission.SOURCES, Permission.SCHEDULES):
            assert KEY_SCOPE_MATRIX[route] == set()
    for route in (('GET', '/api/session'), ('POST', '/api/demo')):
        assert not KEY_SCOPE_MATRIX[route]


def test_old_profile_names_never_create_a_mixed_mcp_key() -> None:
    for access in ('read', 'read-write', 'read-feedback'):
        scopes = key_scopes.scopes_for_access(access)
        assert key_scopes.validate_scopes(scopes) == scopes
    assert 'mcp' not in key_scopes.scopes_for_access('read-write')
    assert 'mcp' not in key_scopes.scopes_for_access('read-feedback')
