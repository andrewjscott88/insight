"""Actor playbooks supplement the shared, bounded planning sections (R06)."""

from __future__ import annotations

from dataclasses import asdict

from sqlalchemy.orm import Session

from insight import services
from insight.hunt_guide_plan import planning_sections
from insight.hunt_playbooks import actor_plan
from insight.schemas import ActorInput
from insight.threat_library import library


def test_actor_guides_keep_shared_behaviours_and_logs(db: Session) -> None:
    """Regression: actor playbooks dropped the shared behaviour and log sections on main."""
    lib = library()
    group = lib.groups['G0016']
    plan = actor_plan(
        group.techniques,
        {},
        attack_version=lib.attack_version,
        catalog_url=group.url,
        catalog_modified=group.modified,
    )
    guide = services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR')
    titles = [section.title for section in guide.sections]
    assert titles.count('Start the hunt') == 1
    assert all(section in guide.sections for section in planning_sections(plan.techniques)[1:])
    # Typed hunts mark compatibility copies by subclass; every exported field must still match.
    sections = [asdict(section) for section in guide.sections]
    assert all(asdict(section) in sections for section in plan.sections)


def test_actor_without_techniques_keeps_honest_planning_fallbacks(db: Session) -> None:
    """Regression: an actor without mapped techniques lost the prompts to choose checks and logs."""
    actor = services.create_actor(db, ActorInput(name='Unmapped test group', tlp='GREEN'))
    guide = services.hunt_guide(db, 'actor', actor.id, max_tlp='GREEN')
    sections = {section.title: section.lines for section in guide.sections}
    assert sections['Behaviours to check'] == ('Choose a report with a clear behaviour to test.',)
    assert sections['Logs and data to gather'] == (
        'No log sources are mapped for this choice. Use the source report to plan what to collect.',
    )
    assert guide.tlp == 'GREEN'


def test_actor_catalog_census_restores_bounded_log_guidance(db: Session) -> None:
    """Regression: all 178 bundled actor guides omitted their shared mapped log sources."""
    printed_logs = 0
    for group in library().groups.values():
        guide = services.hunt_guide(db, 'actor', group.id, max_tlp='CLEAR')
        sections = {section.title: section.lines for section in guide.sections}
        assert sections['Behaviours to check'], group.id
        logs = sections['Logs and data to gather']
        assert 1 <= len(logs) <= 31, group.id
        printed_logs += sum(not line.startswith(('No log sources', 'Shows the first')) for line in logs)
    assert printed_logs >= 1_500
