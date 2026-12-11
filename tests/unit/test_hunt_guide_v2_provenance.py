"""Internal playbook provenance keeps typed edits independent of compatibility prose and titles."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, replace

import pytest

from insight.hunt_guide import GuideSection, HuntGuide, LegacyPlaybookSection, PlaybookSection, bounded
from insight.hunt_guide_display import rendering_guide
from insight.hunt_guide_identity import identify
from insight.hunt_guide_payload import legacy_payload, payload_hash, to_document, v2_payload
from insight.hunt_guide_ranking import rank_techniques
from insight.hunt_guide_render import to_markdown
from insight.hunt_guide_structured import structured_hunts
from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES
from insight.threat_library import library

IDS = tuple(dict.fromkeys(tid for template in TEMPLATES for tid in template.technique_ids))


def _guide(ids: tuple[str, ...] = IDS) -> HuntGuide:
    lib = library()
    plan = actor_plan(ids, {}, attack_version=lib.attack_version)
    raw = bounded(
        HuntGuide(
            'actor',
            'provenance-fixture',
            'Playbook provenance fixture',
            'Review the supplied planning facts.',
            'GREEN',
            '2026-12-11T00:00:00+00:00',
            plan.sections,
            rank_techniques(ids, {}),
        )
    )
    typed = structured_hunts(raw, lib, plan=plan)
    assert legacy_payload(typed) == legacy_payload(raw)
    return identify(typed, attack_release=lib.attack_version)


def test_provenance_survives_copies_and_bounds_without_adding_wire_fields() -> None:
    """Regression: bounding or copying a guide must not erase which sections are compatibility copies."""
    guide = _guide()
    document = to_document(guide)
    expected = asdict(guide)
    for copied in (deepcopy(guide), replace(guide), bounded(guide), bounded(bounded(guide))):
        marked = tuple(section for section in copied.sections if isinstance(section, LegacyPlaybookSection))
        assert len(marked) == len(guide.hunts) == 4
        assert asdict(copied) == expected
        assert to_document(copied) == document
        assert v2_payload(copied) == v2_payload(guide)
        assert payload_hash(v2_payload(copied), version=2) == guide.content_hash
        assert legacy_payload(copied) == legacy_payload(guide)
        assert all(
            set(asdict(section)) == {'title', 'lines', 'queries', 'reference_urls', 'code_identifiers'}
            for section in marked
        )
    assert to_document(identify(guide, attack_release=guide.attack_release)) == document


@pytest.mark.parametrize('change', ['rename', 'reorder', 'remove-one', 'remove-all', 'rename-and-query'])
def test_typed_edits_never_restore_obsolete_compatibility_sections(change: str) -> None:
    """Regression: title-based removal duplicated old queries or broke the four-hunt schema after edits."""
    original = _guide()
    hunts = original.hunts
    if change == 'rename':
        hunts = (replace(hunts[0], title='Renamed ' + 'x' * 112), *hunts[1:])
    elif change == 'reorder':
        hunts = tuple(reversed(hunts))
    elif change == 'remove-one':
        hunts = hunts[1:]
    elif change == 'remove-all':
        hunts = ()
    else:
        changed = replace(hunts[0].detections[0], text='DeviceProcessEvents\n| take 1')
        hunts = (
            replace(hunts[0], title='Renamed planning question', detections=(changed,)),
            *hunts[1:],
        )
    guide = identify(replace(original, hunts=hunts), attack_release=original.attack_release)
    document = to_document(guide)
    assert guide.content_hash != original.content_hash
    assert legacy_payload(guide) == legacy_payload(original)
    assert guide.sections == original.sections
    assert not any(section.queries for section in document.sections)
    rendered = rendering_guide(document)
    expected = tuple((query.title, query.language, query.text) for hunt in hunts for query in hunt.detections)
    actual = tuple(
        (query.title, query.language, query.text)
        for section in rendered.sections
        for query in section.queries
    )
    assert actual == expected
    assert len(actual) <= 16
    assert to_markdown(document).count('```') == 2 * len(expected)
    assert v2_payload(bounded(guide)) == v2_payload(guide)
    assert payload_hash(document.model_dump(mode='json'), version=2) == guide.content_hash


def test_independent_narrative_with_identical_title_and_queries_is_preserved() -> None:
    """Regression: filtering by a playbook title also silently discarded an independent narrative section."""
    original = _guide(('T1059.001',))
    compatibility = next(
        section for section in original.sections if isinstance(section, LegacyPlaybookSection)
    )
    independent = GuideSection(
        compatibility.title,
        compatibility.lines,
        compatibility.queries,
        compatibility.reference_urls,
        compatibility.code_identifiers,
    )
    assert not isinstance(independent, PlaybookSection)
    guide = identify(
        replace(original, sections=(*original.sections, independent)), attack_release=original.attack_release
    )
    document = to_document(guide)
    matching = tuple(section for section in document.sections if section.title == independent.title)
    assert len(matching) == 1
    assert matching[0].model_dump() == asdict(independent)
    assert sum(len(section.queries) for section in rendering_guide(document).sections) == 8
    assert len(document.hunts[0].detections) == 4


def test_untyped_template_sections_remain_renderable_until_the_typed_projection_exists() -> None:
    """Regression: provenance must preserve legacy-only pure callers that never attached typed facts."""
    guide = _guide(('T1059.001',))
    source = replace(
        guide,
        hunts=(),
        sections=tuple(
            PlaybookSection(
                section.title,
                section.lines,
                section.queries,
                section.reference_urls,
                section.code_identifiers,
            )
            if isinstance(section, LegacyPlaybookSection)
            else section
            for section in guide.sections
        ),
    )
    document = to_document(source)
    assert not document.hunts
    assert sum(len(section.queries) for section in document.sections) == 4
    assert sum(len(section.queries) for section in rendering_guide(document).sections) == 4
