"""Match fixed templates against pinned ATT&CK detection metadata, never report prose or telemetry."""

from __future__ import annotations

from collections.abc import Iterable
from functools import cache

from .attack import technique
from .hunt_guide_matches import MatchRelation, TemplateMatch
from .hunt_queries import HuntTemplate
from .threat_library import Library, _bundled


@cache
def _pinned_library() -> Library:
    # Selection must not change when an operator syncs a larger catalog or adds procedure prose.
    return _bundled()


def _relation(subject: str, target: str) -> MatchRelation | None:
    original, template = technique(subject), technique(target)
    if original is None or template is None or original.domain != template.domain:
        return None
    if subject == target:
        return 'exact'
    if template.parent_name and subject == target.split('.')[0]:
        return 'parent'
    if original.parent_name and target == subject.split('.')[0]:
        return 'subtechnique'
    return None


def _witnesses(template: HuntTemplate, subject: str, lib: Library) -> tuple[str, ...]:
    context = lib.techniques.get(subject)
    if context is None or not template.data_components or not template.platforms:
        return ()
    found: set[str] = set()
    for component in template.data_components:
        witnesses = {
            detection.id
            for detection in context.detections
            if component in detection.components and set(template.platforms) <= set(detection.platforms)
        }
        if component not in lib.data_components or not witnesses:
            return ()
        found.update(witnesses)
    return tuple(sorted(found))


def template_matches(template: HuntTemplate, subjects: Iterable[str]) -> tuple[TemplateMatch, ...]:
    """Keep only exact or immediate parent/child matches with every required component and platform.

    Subject IDs remain the catalog mappings or explicit report tags supplied by the caller. Siblings,
    missing detection metadata and software-derived methods do not create a match. The same pinned
    source validates both the authored template method and the subject method's detection witnesses.
    """
    if not template.telemetry_family:
        return ()
    lib = _pinned_library()
    source = lib.sources['attack']
    found = []
    for subject in sorted(set(subjects)):
        witnesses = _witnesses(template, subject, lib)
        if not witnesses:
            continue
        for target in sorted(template.technique_ids):
            relation = _relation(subject, target)
            if relation is None or not _witnesses(template, target, lib):
                continue
            found.append(
                TemplateMatch(
                    subject,
                    target,
                    relation,
                    tuple(sorted(template.data_components)),
                    witnesses,
                    source['version'],
                    source['sha256'],
                )
            )
    return tuple(found)
