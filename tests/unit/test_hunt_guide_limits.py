"""General evidence limits appear once, and setup notes describe only available examples."""

from __future__ import annotations

import re
from dataclasses import asdict, replace
from io import BytesIO

import pytest
from pypdf import PdfReader
from sqlalchemy.orm import Session
from tests.quality.fixture_db import FIXED_NOW, SAVED_KINDS, fixture_db, isolated_catalog, subjects

from insight import services
from insight.hunt_guide import GuideQuery, GuideSection, bounded, query_languages, to_markdown, to_pdf
from insight.hunt_playbooks import actor_plan
from insight.hunt_queries import TEMPLATES
from insight.schemas import ActorInput

LANGUAGES = re.compile(r'\b(?:KQL|SPL|EQL|Lucene)\b', re.IGNORECASE)


@pytest.mark.parametrize('catalog', [False, True], ids=['analyst-actor', 'catalog-actor'])
def test_zero_query_actor_has_no_query_language_notes(db: Session, catalog: bool) -> None:
    """Regression: actors without a matching playbook still advertised all four query languages."""
    ref = 'G1045' if catalog else services.create_actor(db, ActorInput(name='Sparse actor', tlp='CLEAR')).id
    guide = services.hunt_guide(db, 'actor', ref, max_tlp='CLEAR')
    assert not any(section.queries for section in guide.sections)
    for content in (
        str(asdict(guide)),
        to_markdown(guide),
        '\n'.join(page.extract_text() for page in PdfReader(BytesIO(to_pdf(guide))).pages),
    ):
        assert not LANGUAGES.search(content)
        assert 'Example queries keep their original syntax' not in content


@pytest.mark.parametrize('seeded', [False, True], ids=['empty', 'seeded'])
def test_every_catalog_and_saved_guide_has_one_bounded_evidence_block(seeded: bool) -> None:
    """Regression: general evidence caveats were repeated across openings, playbooks and five-line endings."""
    built_kinds, zero_query_kinds = set(), set()
    with isolated_catalog() as catalog, fixture_db(catalog, seeded=seeded, now=FIXED_NOW) as db:
        for subject in subjects(catalog):
            try:
                guide = services.hunt_guide(db, subject.kind, subject.ref, max_tlp='CLEAR', now=FIXED_NOW)
            except LookupError:
                assert not seeded
                assert subject.kind in SAVED_KINDS
                continue
            built_kinds.add(guide.kind)
            limits = [section for section in guide.sections if section.title == 'Gaps and limits']
            assert len(limits) == 1
            assert guide.sections[1] == limits[0]
            assert len(limits[0].lines) == 4
            content = '\n'.join(line for section in guide.sections for line in section.lines)
            assert content.count('No search, exploit or rule has run.') == 1
            assert 'Only current reports within your sharing limit' in limits[0].lines[-1]
            assert 'report bodies, publisher summaries and private notes' in limits[0].lines[-1]
            assert 'Keep the TLP label' in limits[0].lines[-1]
            assert 'context and reuse terms' in limits[0].lines[-1]
            assert 'known safe, warning-listed and expired-verdict' in content
            assert 'unknown verdict' in content
            if not any(section.queries for section in guide.sections):
                zero_query_kinds.add(guide.kind)
                assert not LANGUAGES.search(str(asdict(guide))), (guide.kind, guide.ref)
                assert 'Example queries have not been verified' not in content
            else:
                assert 'Example queries have not been verified against your systems.' in limits[0].lines[2]
    assert built_kinds == {'actor', 'software', 'theme', 'industry'} | (set(SAVED_KINDS) if seeded else set())
    assert {'software', 'theme', 'industry'} <= zero_query_kinds
    if seeded:
        assert zero_query_kinds >= SAVED_KINDS
    else:
        assert 'actor' in zero_query_kinds


@pytest.mark.parametrize('text', [None, '', ' ', 'x' * 101])
def test_absent_or_rejected_examples_do_not_enable_setup_notes(text: str | None) -> None:
    """Regression: matching a template is insufficient when it has no supported printable queries."""
    queries = () if text is None else (GuideQuery('Synthetic example', 'kql', text),)
    template = replace(TEMPLATES[0], queries=queries)
    plan = actor_plan(template.technique_ids, {}, attack_version='20.1', templates=(template,))
    assert len(plan.playbooks) == 1
    assert not query_languages(plan.sections)
    assert not LANGUAGES.search('\n'.join(plan.sections[0].lines))
    assert not any(section.title == 'Query language and field references' for section in plan.sections)
    assert not any(section.title == 'Follow a lead in Security Onion 2.4' for section in plan.sections)


@pytest.mark.parametrize('index', range(4))
def test_setup_describes_only_the_printable_platform(index: int) -> None:
    template = TEMPLATES[0]
    query = template.queries[index]
    plan = actor_plan(
        template.technique_ids, {}, attack_version='20.1', templates=(replace(template, queries=(query,)),)
    )
    assert query_languages(plan.sections) == {query.language}
    overview = '\n'.join(plan.sections[0].lines)
    assert ('Microsoft Defender' in overview) == (query.language == 'kql')
    assert ('Splunk' in overview) == (query.language == 'spl')
    assert ('Elastic EQL' in overview) == (query.language == 'elastic-eql')
    assert ('Security Onion Hunt' in overview) == (query.language == 'security-onion')


def test_language_notes_share_the_renderers_whole_query_and_section_caps(db: Session) -> None:
    """Regression: omitted invalid/overflow code must not advertise an absent query language."""
    good = GuideQuery('Example', 'kql', 'DeviceProcessEvents | take 1')
    absent = GuideQuery('Overflow example', 'spl', 'index=example')
    base = services.hunt_guide(db, 'actor', 'G1045', max_tlp='CLEAR')
    for sections in (
        (GuideSection('Examples', (), (good,) * 4 + (absent,)),),
        (
            *(GuideSection('Examples', (), (good,)) for _ in range(4)),
            GuideSection('Overflow section', (), (absent,)),
        ),
        (GuideSection('Examples', (), (good,)),)
        + (GuideSection('Evidence', ('Saved context.',)),) * 23
        + (GuideSection('Overflow section', (), (absent,)),),
    ):
        guide = bounded(replace(base, sections=sections))
        rendered = {query.language for section in guide.sections for query in section.queries}
        assert query_languages(sections) == rendered == {'kql'}


def test_consolidation_keeps_query_blind_spots_and_safe_handling(db: Session) -> None:
    """Regression: removing repeated generic caveats must retain each example's technical limits."""
    guide = services.hunt_guide(db, 'actor', 'G0069', max_tlp='CLEAR')
    content = '\n'.join(line for section in guide.sections for line in section.lines)
    assert content.count('No search, exploit or rule has run.') == 1
    assert 'Current means the saved report version, not recent attacker activity.' in content
    assert 'Catalog entry dates are record updates, not attack dates.' in content
    assert 'Do not run the script.' in content
    assert 'Do not execute a decoded command or payload.' in content
    assert 'traffic must still be retained' in content
    for section in guide.sections:
        if section.queries:
            template = next(template for template in TEMPLATES if section.queries == template.queries)
            assert f'Limits: {template.limits}' in section.lines
            assert all(query.text in to_markdown(guide) for query in template.queries)


def test_early_limits_survive_large_evidence_text(db: Session) -> None:
    """Regression: the shared handling block must remain visible when later evidence fills the text budget."""
    guide = services.hunt_guide(db, 'actor', 'G1045', max_tlp='CLEAR')
    limits = guide.sections[1]
    enlarged = replace(
        guide,
        tlp='AMBER',
        sections=(
            *guide.sections[:2],
            GuideSection('Reports used', ('x' * 1_200,) * 150),
            *guide.sections[2:],
        ),
    )
    result = bounded(enlarged)
    assert result.sections[1] == limits
    assert result.tlp == 'AMBER'
    assert any(section.title == 'Guide size limit' for section in result.sections)
