"""Named key scopes and source-address restrictions (ADR 0053). Pure, fail-closed validation."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable
from typing import Final

SCOPES: Final = ('read-intel', 'read-blocklist', 'taxii', 'mcp', 'write-sightings', 'read-feedback', 'admin')
WRITE_SCOPES: Final = frozenset({'write-sightings', 'admin'})
READ_SCOPES: Final = frozenset(set(SCOPES) - WRITE_SCOPES)
MAX_SOURCE_NETWORKS: Final = 32
MAX_OVERLAP_SECONDS: Final = 86_400


def validate_scopes(values: Iterable[str]) -> frozenset[str]:
    """At least one known scope; an MCP credential can never also authorize a write."""
    scopes = frozenset(values)
    if not scopes or not scopes <= set(SCOPES):
        raise ValueError(f'Choose one or more scopes from: {", ".join(SCOPES)}')
    if 'mcp' in scopes and scopes & WRITE_SCOPES:
        raise ValueError('The mcp scope cannot be combined with admin or write-sightings')
    return scopes


def scopes_from_json(value: str) -> frozenset[str]:
    """Read stored scopes without treating invalid, empty or unknown values as broader access."""
    decoded: object = json.loads(value)
    if not isinstance(decoded, list) or not all(isinstance(v, str) for v in decoded):
        raise ValueError('Invalid stored key scopes')
    return validate_scopes(decoded)


def scopes_for_access(access: str) -> frozenset[str]:
    """Compatibility names for newly scoped keys, never the migration-only legacy grant.

    The old read-feedback profile becomes read access plus sightings intake. Its legacy RFI intake is
    retained only on migrated credentials; a new RFI writer must explicitly use the admin scope.
    """
    if access == 'read':
        return READ_SCOPES
    if access == 'read-feedback':
        return frozenset((READ_SCOPES - {'mcp'}) | {'write-sightings'})
    if access == 'read-write':
        return frozenset((READ_SCOPES - {'mcp'}) | WRITE_SCOPES)
    raise ValueError('Access must be one of: read, read-feedback, read-write')


def access_for_scopes(scopes: frozenset[str]) -> str:
    """Role ceiling for scoped keys: admin scope still never grants a person's admin role."""
    if 'admin' in scopes:
        return 'read-write'
    return 'read-feedback' if 'write-sightings' in scopes else 'read'


def validate_source_networks(values: Iterable[str]) -> tuple[str, ...]:
    """Canonical literal addresses/CIDRs only. A typo never becomes an unrestricted key."""
    networks = list(values)
    if len(networks) > MAX_SOURCE_NETWORKS:
        raise ValueError(f'At most {MAX_SOURCE_NETWORKS} source networks are allowed')
    canonical = set()
    for value in networks:
        try:
            network = ipaddress.ip_network(value.strip(), strict=True)
        except ValueError as exc:
            raise ValueError(f'Invalid source IP address or network: {value}') from exc
        canonical.add(str(network))
    return tuple(sorted(canonical))


def source_networks_from_json(value: str) -> tuple[str, ...]:
    decoded: object = json.loads(value)
    if not isinstance(decoded, list) or not all(isinstance(v, str) for v in decoded):
        raise ValueError('Invalid stored source networks')
    return validate_source_networks(decoded)


def source_allowed(networks: tuple[str, ...], address: str | None) -> bool:
    """Check the trusted request peer, never a header supplied by the bearer-token holder."""
    if not networks:
        return True
    try:
        peer = ipaddress.ip_address(address or '')
    except ValueError:
        return False
    return any(peer in ipaddress.ip_network(network) for network in networks)
