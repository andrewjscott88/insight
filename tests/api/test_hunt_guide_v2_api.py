"""Versioned guide responses keep typed planning, legacy clients and current access consistent."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from sqlalchemy import select

from insight import services
from insight.models import AuditEvent, Entity, KEVRecord
from insight.schemas import ActorInput, ActorLinkInput, CampaignInput, SoftwareLinkInput, ThreatLinkInput
from insight.threat_library import library

from .test_threat_guides_api import ingest, key

LEGACY_FIELDS = {
    'kind',
    'ref',
    'title',
    'summary',
    'tlp',
    'created_at',
    'sections',
    'techniques',
    'catalog_sources',
    'id',
    'schema_version',
    'content_hash',
    'build_commit',
    'attack_release',
    'valid_until',
}
SECTION_FIELDS = {'title', 'lines', 'queries', 'reference_urls', 'code_identifiers'}
TECHNIQUE_FIELDS = {
    'id',
    'name',
    'tactics',
    'report_ids',
    'evidence_kind',
    'has_playbook',
    'catalog_groups',
    'catalog_group_total',
    'reason',
    'source_url',
    'software_ids',
}
SOURCE_FIELDS = {'source_id', 'title', 'url', 'publisher', 'published_at', 'linked'}


def _audit_ids(app: FastAPI, action: str | None = None) -> set[str]:
    with app.state.session_factory() as db:
        stmt = select(AuditEvent.id)
        if action is not None:
            stmt = stmt.where(AuditEvent.action == action)
        return set(db.scalars(stmt))


def _wire_hash(document: dict[str, Any], version: int) -> str:
    """Recompute the documented wire digest without using the application's serializer or hash helper."""
    content = {
        name: value
        for name, value in document.items()
        if name not in {'id', 'content_hash', 'created_at', 'valid_until'}
    }
    canonical = json.dumps(
        content, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False
    )
    return hashlib.sha256(
        f'insight-hunt-guide-content-v{version}\0'.encode() + canonical.encode()
    ).hexdigest()


@pytest.fixture
def v2_subjects(app: FastAPI) -> dict[str, str]:
    doc = ingest(
        app,
        'Healthcare ransomware advisory',
        'BODY-NOT-FOR-EXPORT T1059.001 CVE-2026-12345 visible-v2-guide.net.',
        'GREEN',
        accept=True,
    )
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G0016', ActorLinkInput(document_id=doc, tlp='GREEN'))
        services.link_software_report(db, 'S0154', SoftwareLinkInput(document_id=doc, tlp='GREEN'))
        campaign = services.create_campaign(db, CampaignInput(name='Synthetic v2 campaign', tlp='GREEN'))
        campaign_id = campaign.id
        services.link_threat(
            db,
            'campaign',
            campaign_id,
            ThreatLinkInput(target_kind='document', target_id=doc, tlp='GREEN'),
        )
        db.add(
            KEVRecord(
                cve='CVE-2026-12345',
                vendor='Example vendor',
                product='Example gateway',
                date_added='2026-12-01',
                due_date='2026-12-31',
                required_action='Apply the vendor fix.',
            )
        )
        indicator = db.scalars(select(Entity).where(Entity.value == 'visible-v2-guide.net')).one()
        indicator_id = indicator.id
    return {
        'actor': 'G0016',
        'theme': 'ransomware',
        'software': 'S0154',
        'industry': 'healthcare',
        'document': doc,
        'cve': 'CVE-2026-12345',
        'exploit': 'CVE-2026-12345',
        'indicator': indicator_id,
        'campaign': campaign_id,
    }


def test_schema_is_authenticated_read_intel_and_does_not_add_a_schema_audit(
    app: FastAPI, client: TestClient
) -> None:
    """Regression: publishing a static schema must not bypass API authentication or audit a guide read."""
    assert client.get('/api/hunt-guides/schema').status_code == 401
    with app.state.session_factory.begin() as db:
        _, reader_token = services.create_api_key(
            db, name='schema-reader', scopes=['read-intel'], max_tlp='GREEN'
        )
        _, mcp_token = services.create_api_key(db, name='mcp-only', scopes=['mcp'], max_tlp='GREEN')
    reader = {'Authorization': f'Bearer {reader_token}'}
    refused = client.get('/api/hunt-guides/schema', headers={'Authorization': f'Bearer {mcp_token}'})
    assert refused.status_code == 403
    # Credential verification has its own throttled use audit. Warm it with an ordinary read first.
    assert client.get('/api/hunt-guides', headers=reader).status_code == 200
    before = _audit_ids(app)
    response = client.get('/api/hunt-guides/schema', headers=reader)
    assert response.status_code == 200, response.text
    schema = response.json()
    Draft202012Validator.check_schema(schema)
    assert schema['$id'] == 'urn:insight:hunt-guide:2'
    assert schema['properties']['schema_version']['const'] == 'insight-hunt-guide-2'
    assert schema['additionalProperties'] is False
    assert {'PlannedHunt', 'ReportTagEvidence', 'ReportReferenceEvidence'} <= set(schema['$defs'])
    assert _audit_ids(app) == before


def test_all_nine_default_guide_kinds_validate_against_the_authenticated_v2_schema(
    app: FastAPI, client: TestClient, v2_subjects: dict[str, str]
) -> None:
    reader = key(app, access='read', max_tlp='GREEN')
    schema_response = client.get('/api/hunt-guides/schema', headers=reader)
    assert schema_response.status_code == 200
    validator = Draft202012Validator(schema_response.json())
    assert len(v2_subjects) == 9
    for kind, ref in v2_subjects.items():
        response = client.get(f'/api/hunt-guides/{kind}/{ref}', headers=reader)
        assert response.status_code == 200, (kind, response.text)
        document = response.json()
        validator.validate(document)
        assert document['schema_version'] == 'insight-hunt-guide-2'
        assert document['kind'] == kind
        assert document['ref'] == ref
        assert document['hunts'], kind
        assert response.headers['cache-control'] == 'no-store'
        assert response.headers['x-insight-guide-hash'] == document['content_hash']
        assert document['content_hash'] == _wire_hash(document, 2)
        assert 'BODY-NOT-FOR-EXPORT' not in response.text
        for hunt in document['hunts']:
            assert hunt['hypotheses']
            assert hunt['success_criteria']
            assert hunt['null_criteria']
            assert hunt['guardrails']
            assert hunt['readiness'] == 'unverified_planning'
            evidence = {item['id']: item for item in hunt['evidence']}
            for item in (*hunt['hypotheses'], *hunt['detections'], *hunt['pivots'], *hunt['guardrails']):
                assert set(item['evidence_ids']) <= set(evidence)
            assert all(query['verification'] == 'unverified' for query in hunt['detections'])
        if kind in {'document', 'cve', 'exploit', 'indicator', 'campaign'}:
            assert any(
                item.get('report_id') == v2_subjects['document']
                for hunt in document['hunts']
                for item in hunt['evidence']
            ), kind


def test_local_actor_keeps_its_identity_and_canonical_catalog_mapping_provenance(
    app: FastAPI, client: TestClient
) -> None:
    """Regression: a local profile UUID must not replace its linked ATT&CK group's evidence source."""
    with app.state.session_factory.begin() as db:
        actor = services.create_actor(
            db, ActorInput(name='Local catalog-linked actor', attack_group_id='G0016', tlp='GREEN')
        )
        ref = actor.id
    reader = key(app, access='read', max_tlp='GREEN')
    schema_response = client.get('/api/hunt-guides/schema', headers=reader)
    assert schema_response.status_code == 200
    response = client.get(f'/api/hunt-guides/actor/{ref}', headers=reader)
    assert response.status_code == 200, response.text
    document = response.json()
    Draft202012Validator(schema_response.json()).validate(document)
    assert document['ref'] == ref != 'G0016'
    assert document['tlp'] == 'GREEN'
    group = library().groups['G0016']
    mappings = [
        item for hunt in document['hunts'] for item in hunt['evidence'] if item['kind'] == 'catalog_mapping'
    ]
    assert mappings
    assert all(
        item['subject_ref'] == 'G0016' and item['source_url'] == group.url and item['tlp'] == 'GREEN'
        for item in mappings
    )
    notes = [note for hunt in document['hunts'] for note in hunt['selection_notes']]
    assert group.url
    assert f'Group source: {group.url}' in notes
    assert group.modified
    assert f'Catalog entry updated: {group.modified}.' in notes


def test_v1_keeps_exact_old_shapes_and_uses_its_own_expected_hash(
    app: FastAPI, client: TestClient, v2_subjects: dict[str, str]
) -> None:
    """Regression: new typed members must not leak into v1 or let one version's digest accept another."""
    reader = key(app, access='read', max_tlp='GREEN')
    path = f'/api/hunt-guides/actor/{v2_subjects["actor"]}'
    old_response = client.get(path, params={'format': 'json', 'version': 1}, headers=reader)
    new_response = client.get(path, headers=reader)
    assert old_response.status_code == new_response.status_code == 200
    old, new = old_response.json(), new_response.json()
    assert set(old) == LEGACY_FIELDS
    assert old['schema_version'] == 'insight-hunt-guide-1'
    assert all(set(section) == SECTION_FIELDS for section in old['sections'])
    assert old['techniques']
    assert all(set(item) == TECHNIQUE_FIELDS for item in old['techniques'])
    assert old['catalog_sources']
    assert all(set(item) == SOURCE_FIELDS for item in old['catalog_sources'])
    old_queries = [query for section in old['sections'] for query in section['queries']]
    assert old_queries
    assert all(set(query) == {'title', 'language', 'text'} for query in old_queries)
    assert [(query['title'], query['language'], query['text']) for query in old_queries] == [
        (query['title'], query['language'], query['text'])
        for hunt in new['hunts']
        for query in hunt['detections']
    ]
    assert old['id'] == new['id']
    assert old['content_hash'] != new['content_hash']
    assert old['content_hash'] == _wire_hash(old, 1)
    assert new['content_hash'] == _wire_hash(new, 2)
    assert old_response.headers['x-insight-guide-hash'] == old['content_hash']
    assert old_response.headers['cache-control'] == 'no-store'
    for version, document in ((1, old), (2, new)):
        matching = client.get(
            path, params={'version': version, 'expected_hash': document['content_hash']}, headers=reader
        )
        assert matching.status_code == 200, matching.text
        assert matching.json()['content_hash'] == document['content_hash']
    before = _audit_ids(app, 'hunt.guide')
    for version, wrong, current in ((1, new, old), (2, old, new)):
        rejected = client.get(
            path, params={'version': version, 'expected_hash': wrong['content_hash']}, headers=reader
        )
        assert rejected.status_code == 409
        assert rejected.headers['cache-control'] == 'no-store'
        assert set(rejected.json()['detail']) == {'message', 'current_hash'}
        assert rejected.json()['detail']['current_hash'] == current['content_hash']
        assert 'content-disposition' not in rejected.headers
    assert _audit_ids(app, 'hunt.guide') == before


@pytest.mark.parametrize('version', ['0', '3', '-1', 'invalid', '2.5', 'true'])
def test_invalid_guide_versions_are_rejected_without_a_guide_audit(
    app: FastAPI, client: TestClient, version: str
) -> None:
    before = _audit_ids(app, 'hunt.guide')
    response = client.get(
        '/api/hunt-guides/theme/ransomware',
        params={'version': version},
        headers=key(app, access='read', max_tlp='GREEN'),
    )
    assert response.status_code == 422
    assert _audit_ids(app, 'hunt.guide') == before


@pytest.mark.parametrize('format', ['md', 'pdf'])
def test_v1_is_json_only_and_cannot_mislabel_a_v2_file(app: FastAPI, client: TestClient, format: str) -> None:
    before = _audit_ids(app, 'hunt.guide')
    response = client.get(
        '/api/hunt-guides/theme/ransomware',
        params={'version': 1, 'format': format},
        headers=key(app, access='read', max_tlp='GREEN'),
    )
    assert response.status_code == 422
    assert response.json() == {'detail': 'Version 1 is available only as JSON; use version 2 for downloads.'}
    assert 'content-disposition' not in response.headers
    assert _audit_ids(app, 'hunt.guide') == before


def test_typed_evidence_and_hash_exclude_hidden_reports_and_hidden_associations(
    app: FastAPI, client: TestClient
) -> None:
    """Regression: v2 evidence IDs and structured selection must not bypass report or link visibility."""
    visible = ingest(app, 'Visible guide source', 'BODY-PRIVATE T1059.001', 'GREEN')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G0016', ActorLinkInput(document_id=visible, tlp='GREEN'))
    reader = key(app, access='read', max_tlp='GREEN')
    path = '/api/hunt-guides/actor/G0016'
    baseline = client.get(path, headers=reader)
    assert baseline.status_code == 200
    # A separate telemetry family keeps this report selected beside the visible process example.
    hidden = ingest(app, 'HIDDEN-GUIDE-REPORT', 'BODY-PRIVATE T1547.001', 'AMBER')
    association = ingest(app, 'HIDDEN-GUIDE-ASSOCIATION', 'BODY-PRIVATE T1059.001', 'CLEAR')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G0016', ActorLinkInput(document_id=hidden, tlp='CLEAR'))
        services.link_report(db, 'G0016', ActorLinkInput(document_id=association, tlp='AMBER'))
    public = client.get(path, headers=reader)
    assert public.status_code == 200
    before, current = baseline.json(), public.json()
    assert current['hunts'] == before['hunts']
    assert current['content_hash'] == before['content_hash']
    assert current['tlp'] == 'GREEN'
    assert visible in json.dumps(current['hunts'])
    for secret in (hidden, association, 'HIDDEN-GUIDE', 'BODY-PRIVATE'):
        assert secret not in public.text
    restricted = client.get(path, headers=key(app, access='read', max_tlp='AMBER'))
    assert restricted.status_code == 200
    private = restricted.json()
    assert private['tlp'] == 'AMBER'
    assert hidden in json.dumps(private['hunts'])
    assert association in json.dumps(private['hunts'])
    app.state.settings = replace(app.state.settings, max_tlp='GREEN')
    replay = client.get(
        path,
        params={'expected_hash': private['content_hash']},
        headers=key(app, access='read', max_tlp='AMBER'),
    )
    assert replay.status_code == 409
    assert replay.json()['detail']['current_hash'] == current['content_hash']
    assert hidden not in replay.text
    assert association not in replay.text


@pytest.mark.parametrize('version', [1, 2])
def test_version_selection_and_a_known_hash_never_reveal_a_hidden_subject(
    app: FastAPI, client: TestClient, version: int
) -> None:
    with app.state.session_factory.begin() as db:
        hidden = services.create_actor(db, ActorInput(name='PRIVATE-V2-SUBJECT', tlp='AMBER'))
        ref = hidden.id
    path = f'/api/hunt-guides/actor/{ref}'
    previous = client.get(path, params={'version': version}, headers=key(app, access='read', max_tlp='AMBER'))
    assert previous.status_code == 200
    reader = key(app, access='read', max_tlp='GREEN')
    params = {'version': version, 'expected_hash': previous.json()['content_hash']}
    known = client.get(path, params=params, headers=reader)
    absent = client.get('/api/hunt-guides/actor/missing', params=params, headers=reader)
    assert known.status_code == absent.status_code == 404
    assert known.json() == absent.json() == {'detail': 'Hunt guide choice not found'}
    assert 'PRIVATE-V2-SUBJECT' not in known.text
