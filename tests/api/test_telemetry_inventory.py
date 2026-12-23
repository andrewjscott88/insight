"""Telemetry metadata through the real permission, TLP, audit and validation boundaries."""

from __future__ import annotations

from dataclasses import replace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from insight import services
from insight.telemetry_yaml import MAX_TELEMETRY_YAML_BYTES

ENVIRONMENTS = '/api/telemetry/environments'
IMPORT = '/api/telemetry/import'
YAML = {'Content-Type': 'application/yaml; charset=utf-8'}
BACKEND = {'language': 'spl', 'schema_profile': 'CIM'}
SOURCE = {
    'telemetry_family': 'process',
    'product': 'Sysmon',
    'data_components': ['DC0032'],
    'platforms': ['Windows'],
    'coverage_percent': 80,
    'retention_days': 30,
    'owner': 'SOC',
}


def test_environment_and_children_can_be_managed_independently(authed: TestClient) -> None:
    created = authed.post(ENVIRONMENTS, json={'name': 'Lab'})
    assert created.status_code == 201, created.text
    assert created.json()['tlp'] == 'AMBER'
    identifier = created.json()['id']
    base = f'{ENVIRONMENTS}/{identifier}'
    assert authed.patch(base, json={'name': 'West'}).json()['name'] == 'West'
    backend = authed.post(f'{base}/backends', json=BACKEND)
    source = authed.post(f'{base}/sources', json=SOURCE)
    assert backend.status_code == source.status_code == 201
    backend_id, source_id = backend.json()['id'], source.json()['id']
    backend_url, source_url = f'{base}/backends/{backend_id}', f'{base}/sources/{source_id}'
    assert authed.patch(backend_url, json={'schema_profile': 'CIM5'}).status_code == 200
    assert authed.patch(source_url, json={'retention_days': 90}).status_code == 200
    listed = authed.get(ENVIRONMENTS)
    assert listed.headers['cache-control'] == 'no-store'
    assert [(e['id'], e['name']) for e in listed.json()['environments']] == [(identifier, 'West')]
    detail = authed.get(base)
    assert detail.headers['cache-control'] == 'no-store'
    [saved_backend] = detail.json()['backends']
    [saved_source] = detail.json()['sources']
    assert (saved_backend['id'], saved_backend['language'], saved_backend['schema_profile']) == (
        backend_id,
        'spl',
        'CIM5',
    )
    assert (saved_source['id'], saved_source['data_components'], saved_source['retention_days']) == (
        source_id,
        ['DC0032'],
        90,
    )
    assert authed.delete(backend_url).json() == {'removed': backend_id}
    assert authed.delete(source_url).json() == {'removed': source_id}
    empty = authed.get(base).json()
    assert empty['backends'] == empty['sources'] == []
    assert authed.delete(base).json() == {'deleted': identifier}
    assert authed.get(base).status_code == 404


def test_yaml_import_uses_the_same_permissions_and_audit_actor(app: FastAPI, client: TestClient) -> None:
    with app.state.session_factory.begin() as db:
        key, token = services.create_api_key(db, name='writer', access='read-write', max_tlp='GREEN')
        _, reader = services.create_api_key(db, name='reader', access='read', max_tlp='GREEN')
    writer_headers = {'Authorization': f'Bearer {token}'}
    reader_headers = {'Authorization': f'Bearer {reader}'}
    data = 'name: Montréal\ntlp: GREEN\nbackends:\n  - language: spl\n    schema_profile: CIM\n'.encode()
    imported = client.post(IMPORT, headers=YAML | writer_headers, content=data)
    assert imported.status_code == 201, imported.text
    identifier = imported.json()['id']
    base = f'{ENVIRONMENTS}/{identifier}'
    detail = client.get(base, headers=reader_headers).json()
    assert detail['name'] == 'Montréal'
    assert detail['backends'][0]['schema_profile'] == 'CIM'
    assert client.post(IMPORT, headers=YAML | reader_headers, content=data).status_code == 403
    assert client.post(f'{base}/sources', headers=reader_headers, json=SOURCE).status_code == 403
    assert client.delete(base, headers=reader_headers).status_code == 403
    with app.state.session_factory() as db:
        [event] = [event for event in services.audit_events(db) if event.object_id == identifier]
        assert (event.action, event.actor) == ('telemetry.create', f'api-key:{key.key_id}')
        assert 'Montréal' not in event.detail


@pytest.mark.parametrize('ceiling', ['key', 'instance'])
def test_the_stricter_limit_applies_to_reads_and_writes(
    app: FastAPI, authed: TestClient, monkeypatch: pytest.MonkeyPatch, ceiling: str
) -> None:
    private = authed.post(ENVIRONMENTS, json={'name': 'Private', 'sources': [SOURCE]}).json()
    base = f'{ENVIRONMENTS}/{private["id"]}'
    headers: dict[str, str] = {}
    if ceiling == 'instance':
        monkeypatch.setattr(app.state, 'settings', replace(app.state.settings, max_tlp='GREEN'))
    else:
        with app.state.session_factory.begin() as db:
            _, token = services.create_api_key(db, name='limited', access='read-write', max_tlp='GREEN')
        headers = {'Authorization': f'Bearer {token}'}
    assert authed.get(ENVIRONMENTS, headers=headers).json() == {'environments': []}
    missing = authed.get(f'{ENVIRONMENTS}/missing', headers=headers)
    assert missing.status_code == 404
    for response in (
        authed.get(base, headers=headers),
        authed.patch(base, headers=headers, json={'name': 'Replaced'}),
        authed.post(f'{base}/backends', headers=headers, json=BACKEND),
        authed.delete(base, headers=headers),
    ):
        assert response.status_code == 404
        assert response.json() == missing.json()
        assert response.headers['cache-control'] == 'no-store'
    assert authed.post(ENVIRONMENTS, headers=headers, json={'name': 'Above'}).status_code == 403
    assert authed.post(IMPORT, headers=YAML | headers, content=b'name: Above\n').status_code == 403
    allowed = authed.post(ENVIRONMENTS, headers=headers, json={'name': 'Public', 'tlp': 'GREEN'})
    assert allowed.status_code == 201
    visible = f'{ENVIRONMENTS}/{allowed.json()["id"]}'
    above = authed.post(f'{visible}/sources', headers=headers, json=SOURCE | {'tlp': 'AMBER'})
    assert above.status_code == 403
    assert authed.get(visible, headers=headers).json()['sources'] == []


def test_yaml_source_label_cannot_be_bypassed_by_a_lower_parent(authed: TestClient) -> None:
    data = b"""name: Lab
tlp: GREEN
backends: [{language: spl, schema_profile: splunk-cim}]
sources:
  - telemetry_family: endpoint-registry
    product: Sysmon
    platforms: [Windows]
    data_components: [DC0063]
    owner: SOC
    coverage_percent: 95
    retention_days: 90
    tlp: RED
"""
    assert authed.post(IMPORT, headers=YAML, content=data).status_code == 403
    assert authed.get(ENVIRONMENTS).json()['environments'] == []
    saved = authed.post(IMPORT, headers=YAML, content=data.replace(b'RED', b'AMBER'))
    assert saved.status_code == 201
    assert saved.json()['tlp'] == 'AMBER'
    assert saved.json()['sources'][0]['data_components'] == ['DC0063']
    assert authed.get(f'{ENVIRONMENTS}?limit=1&offset=1').json()['environments'] == []
    assert authed.get(f'{ENVIRONMENTS}?limit=201').status_code == 422


def test_rejected_metadata_stays_out_of_validation_errors(authed: TestClient) -> None:
    private = 'PrivateExample'
    lab = authed.post(ENVIRONMENTS, json={'name': 'Lab'}).json()
    base = f'{ENVIRONMENTS}/{lab["id"]}'
    for response in (
        authed.post(ENVIRONMENTS, json={'name': private, 'backends': [BACKEND | {private: private}]}),
        authed.patch(base, json={'name': None}),
        authed.patch(base, json={}),
        authed.patch(base, json={'sources': [SOURCE | {'owner': private}]}),
        authed.post(f'{base}/sources', json=SOURCE | {'coverage_percent': private}),
        authed.post(IMPORT, headers=YAML, content=f'name: {private}\nsources: ['),
        authed.post(IMPORT, headers=YAML, content=b'name: PrivateExample\xff'),
    ):
        assert response.status_code == 422
        assert private not in response.text
        assert response.headers['cache-control'] == 'no-store'
    assert authed.get(base).json()['name'] == 'Lab'
    assert len(authed.get(ENVIRONMENTS).json()['environments']) == 1


def test_yaml_requires_the_media_type_and_enforces_its_byte_limit(authed: TestClient) -> None:
    assert authed.post(IMPORT, json={'name': 'Lab'}).status_code == 415
    assert MAX_TELEMETRY_YAML_BYTES == 256 * 1024
    body = b'name: Lab\n#'.ljust(MAX_TELEMETRY_YAML_BYTES, b'x')
    oversized = authed.post(IMPORT, headers=YAML, content=iter([body, b'x']))
    assert oversized.status_code == 413
    assert oversized.headers['cache-control'] == 'no-store'
    assert authed.get(ENVIRONMENTS).json() == {'environments': []}
    assert authed.post(IMPORT, headers=YAML, content=body).status_code == 201
