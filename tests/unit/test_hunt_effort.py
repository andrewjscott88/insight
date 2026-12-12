"""Authored effort is bounded, portable, hash-covered and independent of guide evidence."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import FrozenInstanceError, asdict, replace
from typing import Any, cast

import pytest
from pydantic import TypeAdapter, ValidationError
from tests.unit.test_hunt_guide_v2 import NOW, _guide

from insight.hunt_effort import (
    DifficultyFilter,
    EffortOrder,
    HuntEffort,
    effort_lines,
    select_hunts,
    time_label,
)
from insight.hunt_guide_changes import member_digest
from insight.hunt_guide_hunts import Hypothesis, PlannedHunt, hunt_narrative_characters
from insight.hunt_guide_identity import checked_preview, content_hash
from insight.hunt_guide_payload import legacy_payload, to_document
from insight.hunt_guide_render import to_markdown, to_pdf
from insight.hunt_guide_schema import validate_document
from insight.hunt_queries import TEMPLATES
from insight.hunt_template_catalog import catalog, parse_template


def _effort() -> HuntEffort:
    return HuntEffort('foundation', 30, 60, ('Read process trees',), ('Security analyst',))


def _hunt(identifier: str, effort: HuntEffort | None) -> PlannedHunt:
    return PlannedHunt(identifier, identifier, (Hypothesis('Review the saved evidence.'),), effort=effort)


@pytest.mark.parametrize(
    ('field', 'value'),
    [
        ('difficulty', 'expert'),
        ('min_minutes', True),
        ('min_minutes', '30'),
        ('min_minutes', 30.0),
        ('min_minutes', 0),
        ('min_minutes', 90),
        ('max_minutes', 481),
        ('skills', []),
        ('skills', [' ']),
        ('skills', [' Read process trees']),
        ('skills', ['Read\nprocess trees']),
        ('skills', ['Read\tprocess trees']),
        ('skills', ['Read process trees', 'read process trees']),
        ('skills', ['x' * 81]),
        ('roles', [str(number) for number in range(9)]),
        ('roles', [1]),
        ('measured', True),
    ],
)
def test_invalid_or_fabricated_effort_fields_are_refused(field: str, value: object) -> None:
    data = asdict(_effort())
    data[field] = value
    with pytest.raises(ValidationError):
        TypeAdapter(HuntEffort).validate_python(data)


def test_estimate_is_immutable_and_every_packaged_template_requires_authored_values() -> None:
    records = catalog()
    assert len(records) == len(TEMPLATES) == 8
    by_id = {record.id: record for record in records}
    for template in TEMPLATES:
        assert template.effort == by_id[template.key].effort
        assert template.effort is not None
        assert template.effort.skills
        assert template.effort.roles
        with pytest.raises(FrozenInstanceError):
            template.effort.max_minutes = 480  # type: ignore[misc]
        data = by_id[template.key].model_dump_json()
        assert parse_template(data.encode()).effort == template.effort
        raw = by_id[template.key].model_dump()
        del raw['effort']
        with pytest.raises(ValidationError):
            type(by_id[template.key]).model_validate(raw)


def test_filter_uses_upper_time_bound_and_sort_is_stable_with_unrated_last() -> None:
    foundation = _effort()
    intermediate = replace(foundation, difficulty='intermediate', min_minutes=45, max_minutes=90)
    advanced = replace(foundation, difficulty='advanced', min_minutes=60, max_minutes=120)
    hunts = (
        _hunt('unknown', None),
        _hunt('advanced', advanced),
        _hunt('foundation-first', foundation),
        _hunt('intermediate', intermediate),
        _hunt('foundation-second', foundation),
    )
    before = deepcopy(hunts)
    assert select_hunts(hunts) == hunts
    assert select_hunts(hunts, available_minutes=59) == ()
    assert [hunt.id for hunt in select_hunts(hunts, available_minutes=60)] == [
        'foundation-first',
        'foundation-second',
    ]
    assert select_hunts(hunts, difficulty='advanced', available_minutes=90) == ()
    assert [hunt.id for hunt in select_hunts(hunts, difficulty='intermediate')] == ['intermediate']
    expected = ['foundation-first', 'foundation-second', 'intermediate', 'advanced', 'unknown']
    assert [hunt.id for hunt in select_hunts(hunts, order='difficulty')] == expected
    assert [hunt.id for hunt in select_hunts(hunts, order='time')] == expected
    assert hunts == before


@pytest.mark.parametrize('value', [True, False, 0, 4, 481, 60.5, '60'])
def test_invalid_time_filter_cannot_silently_hide_hunts(value: object) -> None:
    with pytest.raises(ValueError, match='Time available'):
        select_hunts((), available_minutes=cast(int, value))


def test_invalid_level_and_order_are_refused() -> None:
    with pytest.raises(ValueError, match='known hunt level'):
        select_hunts((), difficulty=cast(DifficultyFilter, 'expert'))
    with pytest.raises(ValueError, match='known hunt level'):
        select_hunts((), order=cast(EffortOrder, 'speed'))


def test_time_label_preserves_authored_bounds_and_narrative_counts_effort() -> None:
    effort = _effort()
    assert time_label(effort) == '30–60 min'
    assert time_label(replace(effort, min_minutes=60)) == '60 min'
    rated = _hunt('rated', effort)
    unrated = replace(rated, effort=None)
    difference = sum(map(len, effort_lines(effort))) - sum(map(len, effort_lines(None)))
    assert hunt_narrative_characters((rated,)) - hunt_narrative_characters((unrated,)) == difference


def test_effort_survives_typed_exports_and_does_not_change_fixed_queries() -> None:
    for template in TEMPLATES:
        guide = _guide(template)
        document = to_document(guide)
        assert document.hunts[0].effort == template.effort
        roundtrip = validate_document(document.model_dump(mode='json'))
        assert roundtrip == document
        text = to_markdown(document)
        assert all(line in text for line in effort_lines(template.effort))
        assert all(query.text in text for query in template.queries)
        assert to_pdf(document).startswith(b'%PDF-')


def test_effort_only_revision_invalidates_review_and_snapshot_without_changing_v1() -> None:
    """Regression: a new time estimate must not retain the old reviewed content or saved hunt digest."""
    guide = _guide(TEMPLATES[0])
    hunt = guide.hunts[0]
    assert hunt.effort is not None
    changed_hunt = replace(hunt, effort=replace(hunt.effort, max_minutes=120))
    changed = replace(guide, hunts=(changed_hunt,))
    assert content_hash(changed) != guide.content_hash
    assert 'Structured planning facts changed.' in checked_preview(guide, changed, now=NOW)[1]
    assert member_digest(asdict(changed_hunt)) != member_digest(asdict(hunt))
    assert legacy_payload(changed) == legacy_payload(guide)
    assert changed.hunts[0].detections == hunt.detections


def test_old_v2_documents_and_generic_plans_remain_explicitly_unrated() -> None:
    """Regression: loading an older export must not invent time or skill claims from today's templates."""
    old: dict[str, Any] = to_document(_guide(TEMPLATES[0])).model_dump(mode='json')
    del old['hunts'][0]['effort']
    document = validate_document(old)
    assert document.hunts[0].effort is None
    assert document.model_dump(mode='json')['hunts'][0]['effort'] is None
    assert 'Time estimate:' not in to_markdown(document)
    assert _hunt('outline', None).effort is None


def test_old_v2_document_at_the_exact_text_budget_still_validates() -> None:
    """Regression: defaulting absent effort must not add text that invalidates an older full guide."""
    old: dict[str, Any] = {
        'kind': 'document',
        'ref': 'legacy',
        'title': 'An older guide',
        'summary': 'Saved context.',
        'tlp': 'CLEAR',
        'created_at': NOW.isoformat(),
        'sections': [{'title': 'Context', 'lines': ['x' * 1_200] * 33 + ['x' * 399]}],
        'hunts': [{'id': 'outline', 'title': 'Review', 'hypotheses': [{'statement': 'x'}]}],
    }
    document = validate_document(old)
    assert document.hunts[0].effort is None
    assert hunt_narrative_characters(document.hunts) == 1
    assert effort_lines(None) == ()
    old['sections'][0]['lines'].append('x')
    with pytest.raises(ValidationError, match='narrative exceeds'):
        validate_document(old)
