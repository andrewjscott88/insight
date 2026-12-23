"""The package API preserves reviewed planning facts separately from mutable package evidence."""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, update
from tests.unit.test_hunt_guide_typed_captures import _legacy_capture

from insight import services
from insight.models import ActorDocument, Document
from insight.schemas import ActorLinkInput
from insight.stix_export import TLP_MARKINGS

from .test_hunt_packages_api import OBJECTS, doc, key
from .test_threat_guides_api import ingest


def _save(client: TestClient, kind: str, ref: str) -> tuple[str, dict[str, Any]]:
    preview = client.get(f'/api/hunt-guides/{kind}/{ref}')
    assert preview.status_code == 200, preview.text
    guide = preview.json()
    created = client.post(
        '/api/hunt-packages/from-guide',
        json={'kind': kind, 'ref': ref, 'expected_hash': guide['content_hash']},
    )
    assert created.status_code == 201, created.text
    return f'/api/hunt-packages/{created.json()["id"]}', guide


def _item(hunt: dict[str, Any]) -> dict[str, Any]:
    return {
        'id': hunt['id'],
        'title': hunt['title'],
        'template_id': hunt['template_id'],
        'hypotheses': hunt['hypotheses'],
        'queries': hunt['detections'],
        'requirements': hunt['data_requirements'],
    }


def test_saved_actor_items_keep_whole_queries_out_of_prose_stix_and_taxii(
    app: FastAPI, authed: TestClient
) -> None:
    base, preview = _save(authed, 'actor', 'G0016')
    reader = key(app, 'read', 'GREEN')
    detail = authed.get(base, headers=reader)
    assert detail.status_code == 200, detail.text
    assert 'no-store' in detail.headers['cache-control']
    package = detail.json()
    hunts = [_item(hunt) for hunt in preview['hunts']]
    assert package['guide_items'] == {'guide_hash': preview['content_hash'], 'hunts': hunts}
    queries = [query for hunt in hunts for query in hunt['queries']]
    assert queries
    assert all(query['verification'] == 'unverified' for query in queries)
    assert all(query['text'] not in package['hypothesis'] for query in queries)
    assert {item['kind'] for item in package['items']} == {'technique'}

    assert authed.post(f'{base}/publish').status_code == 200
    for path in (f'{base}/stix', OBJECTS):
        response = authed.get(path, headers=reader)
        assert response.status_code == 200, response.text
        assert any(obj['type'] == 'grouping' for obj in response.json()['objects'])
        exported = json.dumps(response.json())
        assert 'guide_items' not in exported
        for query in queries:
            assert json.dumps(query['text'])[1:-1] not in exported


def test_live_and_saved_comparisons_preserve_the_original_query_free_plan(authed: TestClient) -> None:
    """Regression: a later review must not silently replace the plan the analyst saved."""
    report = doc(authed, 'Example report without technique tags.')
    base, preview = _save(authed, 'document', report)
    [original] = preview['hunts']
    assert original['detections'] == []
    saved = {'guide_hash': preview['content_hash'], 'hunts': [_item(original)]}
    assert authed.get(base).json()['guide_items'] == saved
    assert authed.get(f'{base}/guide-changes').json()['item_changes'] == []

    added = authed.post(f'/api/documents/{report}/techniques', json={'technique_id': 'T1059.001'})
    assert added.status_code == 200, added.text
    latest = authed.get(f'/api/hunt-guides/document/{report}').json()
    [current] = latest['hunts']
    assert current['data_requirements']
    changes = authed.get(f'{base}/guide-changes').json()
    [change] = changes['item_changes']
    assert change['hunt_id'] == current['id'] == original['id']
    assert set(change['fields']) == {'hypotheses', 'requirements'}
    assert change['before'] == _item(original)
    assert change['after'] == _item(current)
    review = authed.post(
        f'{base}/guide-reviews',
        json={
            'expected_hash': latest['content_hash'],
            'previous_snapshot_id': changes['before']['snapshot_id'],
        },
    )
    assert review.status_code == 201, review.text
    assert authed.get(f'{base}/guide-changes').json()['item_changes'] == []
    compared = authed.get(
        f'{base}/guide-changes/compare',
        params={'from_hash': preview['content_hash'], 'to_hash': latest['content_hash']},
    )
    assert compared.status_code == 200, compared.text
    assert compared.json()['item_changes'] == [change]
    assert authed.get(base).json()['guide_items'] == saved


@pytest.mark.parametrize('change', ['restricted', 'removed'])
def test_removing_mutable_evidence_never_bypasses_current_access_to_the_saved_source(
    app: FastAPI, authed: TestClient, change: str
) -> None:
    report = doc(authed, 'T1059.001. Historical report.')
    with app.state.session_factory.begin() as db:
        services.link_report(db, 'G0016', ActorLinkInput(document_id=report, tlp='GREEN'))
    base, preview = _save(authed, 'actor', 'G0016')
    package = authed.get(base).json()
    [item] = [item for item in package['items'] if item['kind'] == 'document']
    assert authed.delete(f'{base}/items/{item["id"]}').status_code == 200
    reader = key(app, 'read', 'GREEN')
    assert authed.get(base, headers=reader).json()['guide_items'] == package['guide_items']
    with app.state.session_factory.begin() as db:
        if change == 'restricted':
            db.execute(update(Document).where(Document.id == report).values(tlp='AMBER'))
        else:
            db.execute(delete(ActorDocument).where(ActorDocument.document_id == report))
    denied = authed.get(base, headers=reader)
    missing = authed.get('/api/hunt-packages/missing', headers=reader)
    assert denied.status_code == missing.status_code == 404
    assert 'no-store' in denied.headers['cache-control']
    assert denied.headers['cache-control'] == missing.headers['cache-control']
    assert denied.json() == missing.json()
    assert preview['content_hash'] not in denied.text
    assert authed.get(f'{base}/guide-changes', headers=reader).status_code == 404
    if change == 'restricted':
        allowed = authed.get(base)
        assert allowed.status_code == 200
        assert allowed.json()['tlp'] == 'AMBER'
        assert allowed.json()['guide_items'] == package['guide_items']
    else:
        assert authed.get(base).status_code == 404


def test_manual_and_legacy_packages_never_invent_structured_hunts(app: FastAPI, authed: TestClient) -> None:
    manual = authed.post('/api/hunt-packages', json={'title': 'Manual', 'hypothesis': 'Original plan'})
    assert manual.status_code == 201
    with app.state.session_factory.begin() as db:
        legacy_id, _ = _legacy_capture(db)
    for identifier in (manual.json()['id'], legacy_id):
        base = f'/api/hunt-packages/{identifier}'
        detail = authed.get(base)
        assert detail.status_code == 200, detail.text
        assert detail.json()['guide_items'] is None
        changes = authed.get(f'{base}/guide-changes')
        assert changes.status_code == 200, changes.text
        assert changes.json()['available'] == (identifier == legacy_id)
        assert changes.json()['item_changes'] is None


@pytest.fixture
def relabelled_package(app: FastAPI, authed: TestClient) -> tuple[str, str]:
    report = ingest(app, 'Restricted source marker', 'Example activity T1059.001.', 'GREEN')
    base, guide = _save(authed, 'document', report)
    assert 'Restricted source marker' in guide['title']
    # Only the original snapshot still depends on this report after the mutable link is removed.
    [item] = [row for row in authed.get(base).json()['items'] if row['kind'] == 'document']
    assert authed.delete(f'{base}/items/{item["id"]}').status_code == 200
    published = authed.post(f'{base}/publish')
    assert published.status_code == 200, published.text
    assert published.json()['tlp'] == 'GREEN'
    with app.state.session_factory.begin() as db:
        db.execute(update(Document).where(Document.id == report).values(tlp='AMBER'))
    return base, guide['title']


@pytest.mark.parametrize('action', ['list', 'taxii', 'stix', 'edit'])
def test_green_cannot_read_a_relabelled_package_title_or_edit_the_package(
    app: FastAPI, authed: TestClient, relabelled_package: tuple[str, str], action: str
) -> None:
    """Regression: a copied document title must not be served under the original package label."""
    base, title = relabelled_package
    green = key(app, 'read-write', 'GREEN')
    if action == 'edit':
        response = authed.patch(base, headers=green, json={'hypothesis': 'Unauthorized edit'})
    else:
        path = {'list': '/api/hunt-packages', 'taxii': OBJECTS, 'stix': f'{base}/stix'}[action]
        response = authed.get(path, headers=green)
    assert response.status_code == (200 if action in {'list', 'taxii'} else 404), response.text
    assert title not in response.text
    if action == 'list':
        assert response.json()['hunt_packages'] == []
    elif action == 'taxii':
        assert response.json().get('objects', []) == []
    elif action == 'edit':
        assert authed.get(base).json()['hypothesis'] != 'Unauthorized edit'


@pytest.mark.parametrize('action', ['list', 'stix', 'taxii'])
def test_amber_sees_the_raised_label_on_the_summary_and_every_shared_object(
    app: FastAPI, authed: TestClient, relabelled_package: tuple[str, str], action: str
) -> None:
    base, title = relabelled_package
    path = {'list': '/api/hunt-packages', 'taxii': OBJECTS, 'stix': f'{base}/stix'}[action]
    response = authed.get(path, headers=key(app, 'read', 'AMBER'))
    assert response.status_code == 200, response.text
    if action == 'list':
        [package] = response.json()['hunt_packages']
        assert (package['title'], package['tlp']) == (title, 'AMBER')
        return
    objects = response.json()['objects']
    [grouping] = [obj for obj in objects if obj['type'] == 'grouping']
    assert grouping['name'] == title
    assert [obj['id'] for obj in objects if obj['type'] == 'marking-definition'] == [TLP_MARKINGS['AMBER']]
    for obj in objects:
        if obj['type'] != 'marking-definition':
            assert obj['object_marking_refs'] == [TLP_MARKINGS['AMBER']]
