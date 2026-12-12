"""Build typed planning facts from selected templates and visible evidence, never from rendered prose."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import replace
from itertools import chain, islice
from typing import cast

from .hunt_guide import GuideTechnique, HuntGuide, LegacyPlaybookSection, PlaybookSection
from .hunt_guide_hunts import (
    TLP,
    CatalogMappingEvidence,
    Criterion,
    DataRequirement,
    DetectionExample,
    Evidence,
    Guardrail,
    Hypothesis,
    Pivot,
    PlannedHunt,
    ReportReferenceEvidence,
    ReportTagEvidence,
    SoftwareRelationshipEvidence,
    SourceEvidence,
    TechniqueReferenceEvidence,
)
from .hunt_guide_matches import match_notes
from .hunt_playbooks import MAX_PLAYBOOKS, ActorPlan, ActorPlaybook
from .threat_library import Group, Library

_SUCCESS = (
    Criterion(
        'Review each matching record against the question and known benign causes. '
        'Record a supported lead only after that review.'
    ),
)
_NULL = (
    Criterion(
        'A result with no matches covers only the systems and dates searched. '
        'Missing logs or gaps in coverage leave the result unknown.'
    ),
)
_GUARDS = (
    Guardrail('authorization', 'Confirm permission, systems and dates before checking any logs.'),
    Guardrail('execution', 'Insight does not run these checks or grant permission to run them.'),
    Guardrail('interpretation', 'A match is a lead to review; no match does not prove safety.'),
    Guardrail('sharing', 'Keep the guide sharing label and the source reuse terms.'),
    Guardrail('coverage', 'Confirm that the required logs cover the systems and dates in scope.'),
)


def _source(url: str, template_id: str, tlp: TLP) -> SourceEvidence:
    return SourceEvidence(
        id='source:' + hashlib.sha256(url.encode('utf-8')).hexdigest()[:24],
        source_url=url,
        source_id=template_id,
        tlp=tlp,
    )


def _playbook_evidence(
    playbook: ActorPlaybook, guide: HuntGuide, group: Group | None
) -> tuple[Evidence, ...]:
    label = cast(TLP, guide.tlp)
    evidence: list[Evidence] = [
        CatalogMappingEvidence(
            id=f'catalog:{group.id if group else guide.ref}:{tid}',
            subject_ref=group.id if group else guide.ref,
            technique_id=tid,
            source_url=(
                group.url if group else f'https://attack.mitre.org/techniques/{tid.replace(".", "/")}/'
            ),
            tlp=label,
        )
        for tid in playbook.catalog_ids
    ]
    for tid, reports in playbook.report_matches:
        evidence.extend(
            ReportTagEvidence(id=f'report:{ref}:{tid}', report_id=ref, technique_id=tid, tlp=label)
            for ref in reports
        )
    evidence.extend(_source(url, playbook.template.key, label) for url in playbook.template.sources)
    return tuple(evidence)


def _playbook_notes(playbook: ActorPlaybook, lib: Library, group: Group | None) -> tuple[str, ...]:
    notes = list(match_notes(playbook.matches, playbook.template.telemetry_family))
    if playbook.catalog_ids:
        notes.append(
            f'Basis: ATT&CK {lib.attack_version} catalog history lists {", ".join(playbook.catalog_ids)} '
            'for this group.'
        )
        if group and group.url:
            notes.append(f'Group source: {group.url}')
        if group and group.modified:
            notes.append(f'Catalog entry updated: {group.modified}.')
    for tid, refs in playbook.report_matches:
        notes.append(
            f'Basis: {tid} is tagged on {len(refs)} current linked '
            f'{"report" if len(refs) == 1 else "reports"}. Report IDs: {", ".join(refs)}.'
        )
    return tuple(notes)


def _actor_hunt(playbook: ActorPlaybook, guide: HuntGuide, lib: Library, group: Group | None) -> PlannedHunt:
    template = playbook.template
    evidence = _playbook_evidence(playbook, guide, group)
    refs = tuple(item.id for item in evidence)
    # The existing bounder has the final say on which fixed query bytes may be included.
    printable = {query for section in guide.sections for query in section.queries}
    return PlannedHunt(
        id=f'template:{template.key}',
        title=template.title,
        template_id=template.key,
        telemetry_family=template.telemetry_family,
        template_matches=playbook.matches,
        effort=template.effort,
        technique_ids=playbook.technique_ids,
        hypotheses=(
            Hypothesis(template.hypothesis, technique_ids=playbook.technique_ids, evidence_ids=refs),
        ),
        data_requirements=tuple(DataRequirement(item) for item in template.prerequisites),
        detections=tuple(
            DetectionExample(
                id=f'{template.key}:{query.language}',
                title=query.title,
                language=query.language,
                text=query.text,
                technique_ids=playbook.technique_ids,
                evidence_ids=refs,
            )
            for query in template.queries
            if query in printable
        ),
        success_criteria=_SUCCESS,
        null_criteria=_NULL,
        steps=template.steps,
        selection_notes=_playbook_notes(playbook, lib, group),
        pivots=tuple(Pivot(item, evidence_ids=refs) for item in template.triage),
        guardrails=(
            *_GUARDS,
            *(Guardrail('false_positive', item, evidence_ids=refs) for item in template.false_positives),
            Guardrail('query_limit', template.limits, evidence_ids=refs),
        ),
        evidence=evidence,
    )


def _technique_evidence(item: GuideTechnique, tlp: TLP) -> tuple[Evidence, ...]:
    evidence: list[Evidence] = [
        TechniqueReferenceEvidence(
            id=f'technique:{item.id}', technique_id=item.id, source_url=item.source_url, tlp=tlp
        )
    ]
    evidence.extend(
        ReportTagEvidence(id=f'report:{ref}:{item.id}', report_id=ref, technique_id=item.id, tlp=tlp)
        for ref in item.report_ids
    )
    return tuple(evidence)


def _software_evidence(guide: HuntGuide, tlp: TLP) -> Iterator[SoftwareRelationshipEvidence]:
    for item in guide.techniques[:12]:
        for ref in item.software_ids:
            yield SoftwareRelationshipEvidence(
                id=f'software:{ref}:{item.id}',
                software_id=ref,
                technique_id=item.id,
                source_url=f'https://attack.mitre.org/software/{ref}/',
                tlp=tlp,
            )


def _planning_evidence(
    guide: HuntGuide, report_ids: tuple[str, ...], tlp: TLP
) -> tuple[tuple[Evidence, ...], tuple[str, ...]]:
    context: tuple[Evidence, ...] = (
        *(ReportReferenceEvidence(id=f'report:{ref}', report_id=ref, tlp=tlp) for ref in report_ids),
        *(item for ranked in guide.techniques[:12] for item in _technique_evidence(ranked, tlp)),
    )
    total = len(context) + sum(len(item.software_ids) for item in guide.techniques[:12])
    evidence = tuple(islice(chain(context, _software_evidence(guide, tlp)), 512))
    notes: tuple[str, ...] = ()
    if total > len(evidence):
        notes = (
            f'This hunt lists {len(evidence)} of {total} evidence relationships. '
            'The complete ranked technique records retain the remaining software source IDs.',
        )
    return evidence, notes


def _requirements(guide: HuntGuide, lib: Library) -> tuple[DataRequirement, ...]:
    sources: dict[str, None] = {}
    for ranked in guide.techniques[:12]:
        context = lib.techniques.get(ranked.id)
        if (context is None or not context.detections) and '.' in ranked.id:
            context = lib.techniques.get(ranked.id.split('.')[0])
        if context is None:
            continue
        for detection in context.detections[:3]:
            descriptions = [lib.data_components.get(ref, ref) for ref in detection.components[:6]]
            descriptions.extend(detection.log_sources[:6])
            for description in descriptions:
                clean = ' '.join(description.split())[:1_200]
                if clean:
                    sources.setdefault(clean, None)
    return tuple(DataRequirement(item) for item in list(sources)[:30])


def structured_hunts(
    guide: HuntGuide,
    lib: Library,
    *,
    plan: ActorPlan | None = None,
    catalog_group: Group | None = None,
    report_ids: tuple[str, ...] = (),
) -> HuntGuide:
    """Attach at most six source-selected starters, or one explicit plan without query examples.

    The caller supplies a bounded guide assembled under the current reader's limit. All evidence
    carries that aggregate label; the typed projection does not reach back into reports or change
    query selection, verification, attribution or the documentation-quality score.
    """
    if plan and plan.playbooks:
        group = catalog_group or lib.groups.get(guide.ref)
        hunts = tuple(_actor_hunt(playbook, guide, lib, group) for playbook in plan.playbooks[:MAX_PLAYBOOKS])
    else:
        label = cast(TLP, guide.tlp)
        evidence, notes = _planning_evidence(guide, report_ids, label)
        refs = tuple(item.id for item in evidence)
        techniques = tuple(item.id for item in guide.techniques[:12])
        hunts = (
            PlannedHunt(
                id=f'planning:{guide.kind}:{guide.ref}',
                title='Plan checks from the saved evidence',
                technique_ids=techniques,
                hypotheses=(
                    Hypothesis(
                        'Choose a testable question from the saved evidence, then check it in your own logs.',
                        technique_ids=techniques,
                        evidence_ids=refs,
                    ),
                ),
                data_requirements=_requirements(guide, lib),
                success_criteria=_SUCCESS,
                null_criteria=_NULL,
                guardrails=_GUARDS,
                evidence=evidence,
                selection_notes=notes,
            ),
        )
    sections = tuple(
        LegacyPlaybookSection(
            section.title, section.lines, section.queries, section.reference_urls, section.code_identifiers
        )
        if isinstance(section, PlaybookSection)
        else section
        for section in guide.sections
    )
    return replace(guide, sections=sections, hunts=hunts)
