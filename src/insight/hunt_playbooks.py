"""Select reviewed hunt starters from exact actor evidence; no inference, data access or execution."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .attack import technique
from .hunt_guide import GuideSection
from .hunt_queries import TEMPLATES, HuntTemplate
from .hunt_query_elastic import ECS_DLL, ECS_PROCESS, ECS_REGISTRY, EQL_SYNTAX, LUCENE_SYNTAX, ONION_HUNT

MAX_PLAYBOOKS = 4
SECURITY_ONION_DOCS = 'https://docs.securityonion.net/en/2.4/'


@dataclass(frozen=True, slots=True)
class ActorPlaybook:
    template: HuntTemplate
    technique_ids: tuple[str, ...]
    catalog_ids: tuple[str, ...]
    report_matches: tuple[tuple[str, tuple[str, ...]], ...]


@dataclass(frozen=True, slots=True)
class ActorPlan:
    playbooks: tuple[ActorPlaybook, ...]
    sections: tuple[GuideSection, ...]
    techniques: tuple[str, ...]


def _matches(
    catalog: set[str], reports: Mapping[str, tuple[str, ...]], templates: tuple[HuntTemplate, ...]
) -> list[ActorPlaybook]:
    known = catalog | {tid for tid, refs in reports.items() if refs}
    found = []
    for template in templates:
        ids = tuple(sorted(known.intersection(template.technique_ids)))
        if ids:
            found.append(
                ActorPlaybook(
                    template,
                    ids,
                    tuple(tid for tid in ids if tid in catalog),
                    tuple((tid, reports[tid]) for tid in ids if reports.get(tid)),
                )
            )
    return sorted(found, key=lambda p: (not p.report_matches, p.template.priority, p.template.key))


def _section(
    playbook: ActorPlaybook, number: int, attack_version: str, catalog_url: str, catalog_modified: str
) -> GuideSection:
    template = playbook.template
    lines = [
        f'Hypothesis: {template.hypothesis}',
        'Exact technique matches: ' + ', '.join(playbook.technique_ids),
    ]
    if playbook.catalog_ids:
        lines.append(
            f'Basis: ATT&CK {attack_version} catalog history lists {", ".join(playbook.catalog_ids)} '
            'for this group. This is not a claim of activity in your systems.'
        )
        if catalog_url:
            lines.append(f'Group source: {catalog_url}')
        if catalog_modified:
            lines.append(f'Catalog entry updated: {catalog_modified}. This is not an attack date.')
    for tid, refs in playbook.report_matches:
        lines.append(
            f'Basis: {tid} is tagged on {len(refs)} current linked '
            f'{"report" if len(refs) == 1 else "reports"}. Report IDs: {", ".join(refs)}. '
            'An analyst linked the report; the tag alone does not prove who carried out an event.'
        )
    lines.extend(f'Requires: {item}' for item in template.prerequisites)
    lines.extend(f'Step {i}. {item}' for i, item in enumerate(template.steps, 1))
    lines.extend(f'Other possible cause: {item}' for item in template.false_positives)
    lines.extend(f'Review a match: {item}' for item in template.triage)
    lines.append(f'Limits: {template.limits}')
    lines.extend(f'Source: {source}' for source in template.sources)
    return GuideSection(f'Playbook {number}: {template.title}', tuple(lines), queries=template.queries)


def _security_onion_workflow() -> GuideSection:
    return GuideSection(
        'Follow a lead in Security Onion 2.4',
        (
            '1. Check endpoint coverage. These examples need the Windows fields named in each playbook. '
            'Elastic Agent and a receiving deployment with Logstash must already be set up. '
            'A network-only sensor does not supply process, registry or DLL events.',
            '2. In Hunt, set the date picker to your chosen window and start with a small result limit. '
            'Paste the Security Onion example, which uses Lucene clauses in Onion Query Language (OQL). '
            'Check the host, time and source fields in a matching event before widening the search.',
            '3. Resolve the host IP at the time of the event from trusted address records. In Hunt, use '
            'the event field pivots for source.ip or destination.ip to check both directions. Group by '
            'event.dataset and inspect the datasets actually present for Zeek connection, DNS, HTTP or '
            'TLS records and Suricata alerts. A network sensor must have seen the traffic.',
            '4. Review related Alerts and pivot to Hunt. Use network.community_id when present to '
            'find records for the same flow. Without it, compare source and destination IPs and ports, '
            'transport protocol and timestamps. That fallback is a candidate link, not a unique match '
            'or proof of cause.',
            '5. Pivot a related event to PCAP, or choose the matching stream. Packet capture must have '
            'been enabled and the traffic must still be retained. Review the connection and visible '
            'content; encrypted or missing packets can leave gaps.',
            '6. Use the local CyberChef link to decode copied values or change text encodings in an '
            'approved isolated analysis setting. Do not execute a decoded command or payload.',
            '7. If the Osquery integration is already enabled in Elastic Fleet, open Osquery Manager '
            'from the console for approved host queries. Use it to check current host facts; these do '
            'not replace historical logs. The playbook queries here are not Osquery SQL.',
            '8. Escalate an event to Cases when it needs follow-up. Keep the event, query, dates, host, '
            'source, gaps and other possible causes with the case. Cases can hold logs, comments, '
            'attachments and observables. Send confirmed sightings or requests for information back '
            'to Insight; no tool here runs or configures Security Onion for you.',
            *(
                f'Source: {SECURITY_ONION_DOCS}{page}.html'
                for page in (
                    'alerts',
                    'dashboards',
                    'cases',
                    'pcap',
                    'cyberchef',
                    'elastic-agent',
                    'elastic-fleet',
                    'osquery-manager',
                    'zeek',
                    'suricata',
                )
            ),
        ),
    )


def actor_plan(
    catalog_ids: Iterable[str],
    report_techniques: Mapping[str, Iterable[str]],
    *,
    attack_version: str,
    catalog_url: str = '',
    catalog_modified: str = '',
    report_count: int = 0,
    reports_capped: bool = False,
    templates: tuple[HuntTemplate, ...] = TEMPLATES,
) -> ActorPlan:
    """Match the whole exact evidence set before choosing at most four distinct behaviour families.

    Callers supply only current, explicitly linked reports within the reader's ceiling. A report tag is
    context, not a claim that an actor used that method. Parent techniques, software and procedure prose
    never supply extra matches. Templates contain fixed reviewed text; no report text enters a query.
    """
    catalog = {tid for tid in catalog_ids if technique(tid) is not None}
    reports = {
        tid: tuple(sorted(set(refs))) for tid, refs in report_techniques.items() if technique(tid) is not None
    }
    known = catalog | {tid for tid, refs in reports.items() if refs}
    matches = _matches(catalog, reports, templates)
    selected, families = [], set()
    for match in matches:
        if match.template.family not in families:
            selected.append(match)
            families.add(match.template.family)
        if len(selected) == MAX_PLAYBOOKS:
            break
    selected_ids = tuple(dict.fromkeys(tid for p in selected for tid in p.technique_ids))
    supported = {tid for p in matches for tid in p.technique_ids}
    overview = [
        'Choose the systems and dates to check. Confirm you may search their logs.',
        'These Windows starter queries need the fields and log sources named in each playbook. '
        'Defender and Splunk use a seven-day example window. Set your own dates and scope.',
        'Use the KQL queries with Microsoft Defender XDR tables. The SPL queries need the Splunk '
        'Common Information Model (CIM) data models or raw events named in each playbook. '
        'They are not for every log setup.',
        'Elastic EQL needs mapped Elastic Common Schema fields. Security Onion Hunt uses Lucene, '
        'not EQL. Set the time range and result limits in those tools before searching.',
        'No query has run in Insight or against your systems. Test and adapt it in your own hunt tool. '
        'A match is a lead to review, not proof of an attack or who caused it.',
        'Defender and Splunk examples show up to 200 rows or grouped results. Narrow the dates and '
        'systems, or adapt the cap for a full review. '
        'Elastic and Security Onion use their own result controls.',
        f'Reviewed {len(known)} exact technique IDs from catalog history and tags on '
        f'{report_count} current linked {"report" if report_count == 1 else "reports"}. '
        'Current means the saved report version, not recent attacker activity.',
        'Linked report matches come first, then the reviewed playbook order. Each playbook covers a '
        'different type of behaviour. This order is a starting point, not a risk score.',
        f'{len(selected_ids)} of {len(known)} technique IDs have a playbook shown. '
        f'{len(known - supported)} have no starter query in this set; '
        f'{len(supported - set(selected_ids))} match a playbook that was not selected.',
    ]
    if reports_capped:
        overview.append(
            'Only the latest 20 current linked reports inform this selection. Older links are left out.'
        )
    if not selected:
        overview.append(
            'No reviewed playbook matches these exact technique IDs. Use the source reports and technique '
            'pages to plan a check. No extra actor methods have been assumed.'
        )
    sections = (
        GuideSection('Start the hunt', tuple(overview)),
        *(_section(p, i, attack_version, catalog_url, catalog_modified) for i, p in enumerate(selected, 1)),
        *(
            (
                _security_onion_workflow(),
                GuideSection(
                    'Query language and field references',
                    tuple(
                        f'Source: {url}'
                        for url in (EQL_SYNTAX, LUCENE_SYNTAX, ECS_PROCESS, ECS_REGISTRY, ECS_DLL, ONION_HUNT)
                    ),
                ),
            )
            if selected
            else ()
        ),
    )
    return ActorPlan(tuple(selected), sections, (*selected_ids, *sorted(known - set(selected_ids))))
