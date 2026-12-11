"""Versioned guides preserve query bytes, old JSON shape, typed identity and reproducible renders."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from insight.hunt_guide import GuideQuery, GuideSection, HuntGuide, bounded
from insight.hunt_guide_display import rendering_guide
from insight.hunt_guide_hunts import Criterion, Guardrail
from insight.hunt_guide_identity import checked_preview, content_hash, identify
from insight.hunt_guide_payload import LEGACY_FIELDS, legacy_payload, payload_hash, to_document
from insight.hunt_guide_plan import planning_sections
from insight.hunt_guide_ranking import rank_techniques
from insight.hunt_guide_render import to_markdown, to_pdf
from insight.hunt_guide_schema import document_schema, validate_document
from insight.hunt_guide_structured import structured_hunts
from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES, HuntTemplate
from insight.threat_library import library

NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)


def _guide(template: HuntTemplate | None = None) -> HuntGuide:
    lib = library()
    group = (
        next(g for g in lib.groups.values() if set(g.techniques) & set(template.technique_ids))
        if template
        else lib.groups['G0016']
    )
    plan = actor_plan(
        group.techniques,
        {},
        attack_version=lib.attack_version,
        catalog_url=group.url,
        catalog_modified=group.modified,
        templates=(template,) if template else TEMPLATES,
    )
    ranked = rank_techniques(group.techniques, {})
    guide = bounded(
        HuntGuide(
            'actor',
            group.id,
            group.name,
            'Review these planning leads.',
            'CLEAR',
            NOW.isoformat(),
            (*plan.sections, *planning_sections(plan.techniques, ranking=ranked)[1:]),
            ranked,
        )
    )
    return identify(
        structured_hunts(guide, lib, plan=plan), attack_release=lib.attack_version, build_commit='a' * 40
    )


def test_all_32_static_examples_roundtrip_without_rewriting_or_verification_claims() -> None:
    """Regression: a schema migration keeps query literals and does not claim verified hunts."""
    count = 0
    for template in TEMPLATES:
        guide = _guide(template)
        document = to_document(guide)
        loaded = validate_document(json.loads(document.model_dump_json()))
        expected = tuple(query.text for query in template.queries)
        actual = tuple(query.text for hunt in loaded.hunts for query in hunt.detections)
        assert actual == expected
        assert all(query in to_markdown(loaded) for query in expected)
        assert to_markdown(document) == to_markdown(loaded)
        assert to_pdf(document) == to_pdf(loaded)
        assert all(hunt.readiness == 'unverified_planning' for hunt in loaded.hunts)
        assert all(query.verification == 'unverified' for hunt in loaded.hunts for query in hunt.detections)
        count += len(expected)
    assert count == 32


def test_legacy_json_has_exact_prior_fields_nested_shapes_and_its_own_digest() -> None:
    guide = _guide()
    legacy = legacy_payload(guide)
    old = asdict(guide)
    assert tuple(legacy) == LEGACY_FIELDS
    assert 'hunts' not in legacy
    assert legacy['schema_version'] == 'insight-hunt-guide-1'
    assert legacy['id'] == guide.id
    for field in ('sections', 'techniques', 'catalog_sources'):
        assert legacy[field] == old[field]
    semantic = {
        key: value
        for key, value in legacy.items()
        if key not in {'id', 'content_hash', 'created_at', 'valid_until'}
    }
    encoded = json.dumps(semantic, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    expected = hashlib.sha256(b'insight-hunt-guide-content-v1\0' + encoded.encode()).hexdigest()
    assert legacy['content_hash'] == expected
    assert legacy['content_hash'] != guide.content_hash


def test_typed_only_change_invalidates_review_and_changes_the_authoritative_render() -> None:
    """Regression: typed criteria could change while a cached prose copy and content hash stayed unchanged."""
    guide = _guide()
    hunt = guide.hunts[0]
    changed = replace(
        guide,
        hunts=(
            replace(hunt, null_criteria=(Criterion('Missing process events leaves this check unknown.'),)),
            *guide.hunts[1:],
        ),
    )
    assert changed.sections == guide.sections
    assert content_hash(changed) != guide.content_hash
    _, notes = checked_preview(guide, changed, now=NOW)
    assert 'Structured planning facts changed.' in notes
    assert 'Missing process events leaves this check unknown.' in to_markdown(to_document(changed))
    for altered in (
        replace(hunt, data_requirements=()),
        replace(hunt, success_criteria=()),
        replace(hunt, pivots=()),
    ):
        assert content_hash(replace(guide, hunts=(altered, *guide.hunts[1:]))) != guide.content_hash
    extra = replace(
        hunt,
        guardrails=(*hunt.guardrails, Guardrail('coverage', 'Review missing event fields.')),
    )
    assert content_hash(replace(guide, hunts=(extra, *guide.hunts[1:]))) != guide.content_hash


def test_v2_digest_is_reproducible_from_json_and_ignores_only_review_clock_fields() -> None:
    guide = _guide()
    document = to_document(guide)
    assert payload_hash(document.model_dump(mode='json'), version=2) == guide.content_hash
    later = identify(
        replace(guide, created_at=(NOW + timedelta(minutes=5)).isoformat()),
        attack_release=guide.attack_release,
        build_commit=guide.build_commit,
    )
    assert later.id == guide.id
    assert later.content_hash == guide.content_hash
    frozen, changes = checked_preview(guide, later, now=NOW + timedelta(minutes=5))
    assert not changes
    assert to_markdown(to_document(frozen)) == to_markdown(document)


def test_typed_guidance_reserves_text_budget_and_remains_idempotent() -> None:
    guide = _guide()
    full = replace(guide, sections=(*guide.sections, GuideSection('Large source', ('x' * 1_200,) * 150)))
    identified = identify(full, attack_release=guide.attack_release, build_commit=guide.build_commit)
    document = to_document(identified)
    assert document.hunts == guide.hunts
    assert any(section.title == 'Guide size limit' for section in document.sections)
    assert payload_hash(document.model_dump(mode='json'), version=2) == identified.content_hash
    assert (
        to_document(
            identify(identified, attack_release=guide.attack_release, build_commit=guide.build_commit)
        )
        == document
    )


def test_query_omission_reserves_a_line_and_discloses_dropped_prose() -> None:
    """Regression: adding a query-omission notice made a bounded section exceed its 150-line contract."""
    raw = replace(
        _guide(),
        hunts=(),
        sections=(
            GuideSection(
                'Examples',
                tuple(f'Line {i}' for i in range(150)),
                (GuideQuery('Too long', 'kql', 'x' * 101),),
            ),
        ),
    )
    found = bounded(raw)
    assert len(found.sections[0].lines) == 150
    assert found.sections[-1].title == 'Guide size limit'
    assert 'Line 149' not in found.sections[0].lines
    assert rendering_guide(to_document(found)).tlp == raw.tlp


def test_planning_only_hunt_retains_report_context_without_inventing_query_matches() -> None:
    raw = HuntGuide(
        'document', 'report-a', 'Planning', 'Review saved evidence.', 'GREEN', NOW.isoformat(), ()
    )
    guide = structured_hunts(raw, library(), report_ids=('report-a',))
    document = to_document(identify(guide, attack_release=library().attack_version))
    assert len(document.hunts) == 1
    hunt = document.hunts[0]
    assert not hunt.detections
    assert not hunt.template_id
    assert not hunt.technique_ids
    assert [(e.kind, e.report_id) for e in hunt.evidence if e.kind == 'report_reference'] == [
        ('report_reference', 'report-a')
    ]
    assert hunt.hypotheses[0].basis == 'fixed_planning'
    assert all(item.tlp == 'GREEN' for item in hunt.evidence)


def test_published_json_schema_is_the_current_runtime_contract() -> None:
    path = Path(__file__).resolve().parents[2] / 'docs/schemas/insight-hunt-guide-2.schema.json'
    assert json.loads(path.read_text(encoding='utf-8')) == document_schema()


def test_many_software_sources_keep_the_typed_list_bounded_with_complete_ranking_provenance() -> None:
    """Regression: large source-linked software sets could exceed the typed evidence limit."""
    ranked = tuple(
        replace(item, software_ids=tuple(f'S{number:04}' for number in range(100)))
        for item in rank_techniques(tuple(library().groups['G0016'].techniques)[:12], {})
    )
    raw = HuntGuide(
        'actor',
        'large-source-set',
        'Planning',
        'Review saved evidence.',
        'AMBER',
        NOW.isoformat(),
        (),
        ranked,
    )
    guide = structured_hunts(raw, library(), report_ids=('visible-report',))
    document = to_document(identify(guide, attack_release=library().attack_version))
    hunt = document.hunts[0]
    assert len(hunt.evidence) == 512
    assert hunt.evidence[0].kind == 'report_reference'
    assert len([item for item in hunt.evidence if item.kind == 'technique_reference']) == len(ranked)
    assert all(len(item.software_ids) == 100 for item in document.techniques)
    assert 'remaining software source IDs' in hunt.selection_notes[0]
    assert 'of 1213 evidence relationships' in to_markdown(document)
    assert all(item.tlp == 'AMBER' for item in hunt.evidence)


def test_local_actor_identity_preserves_the_resolved_catalog_mapping_source() -> None:
    """Regression: a local actor ID must not replace its explicitly linked catalog group provenance."""
    lib = library()
    group = lib.groups['G0016']
    plan = actor_plan(
        group.techniques,
        {},
        attack_version=lib.attack_version,
        catalog_url=group.url,
        catalog_modified=group.modified,
    )
    raw = replace(_guide(), ref='local-actor-id', tlp='GREEN', hunts=())
    guide = structured_hunts(raw, lib, plan=plan, catalog_group=group)
    document = to_document(identify(guide, attack_release=lib.attack_version))
    mappings = [item for hunt in document.hunts for item in hunt.evidence if item.kind == 'catalog_mapping']
    assert document.ref == 'local-actor-id'
    assert mappings
    assert all(item.subject_ref == 'G0016' and item.source_url == group.url for item in mappings)
    assert all(item.tlp == 'GREEN' for item in mappings)
    content = to_markdown(document)
    assert f'Group source: <{group.url}>' in content
    assert f'Catalog entry updated: {group.modified}.' in content
