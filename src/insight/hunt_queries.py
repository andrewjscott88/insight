"""Reviewed Windows hunt starters, selected by exact stored technique relationships.

Only templates whose verified tier is silver or gold print (R21, ADR 0087); bronze stays staged in the
catalog.
"""

from collections.abc import Callable
from dataclasses import dataclass

from .hunt_effort import HuntEffort
from .hunt_events import printable
from .hunt_guide import GuideQuery
from .hunt_query_elastic import QUERY_PAIRS as ELASTIC_QUERIES
from .hunt_query_text import QUERY_PAIRS as DEFENDER_SPLUNK_QUERIES
from .hunt_template_catalog import catalog
from .hunt_template_schema import HuntTemplateRecord
from .hunt_verify import PRINTABLE

QUERY_PAIRS = {key: queries + ELASTIC_QUERIES[key] for key, queries in DEFENDER_SPLUNK_QUERIES.items()}


@dataclass(frozen=True, slots=True)
class HuntTemplate:
    key: str
    title: str
    technique_ids: tuple[str, ...]
    family: str
    priority: int
    hypothesis: str
    prerequisites: tuple[str, ...]
    steps: tuple[str, ...]
    false_positives: tuple[str, ...]
    triage: tuple[str, ...]
    limits: str
    sources: tuple[str, ...]
    queries: tuple[GuideQuery, ...]
    effort: HuntEffort | None = None
    data_components: tuple[str, ...] = ()
    telemetry_family: str = ''
    platforms: tuple[str, ...] = ()


PROCESS = 'https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table'
REGISTRY = 'https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table'
IMAGE_LOAD = 'https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table'
CIM = 'https://help.splunk.com/en/splunk-cloud-platform/common-information-model/6.3/data-models/endpoint'
TSTATS = 'https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/search-commands/tstats'
SYSMON = 'https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon'
# Reviewed schema names used in the fixed prose below. These are display literals, never query input.
FIELD_IDENTIFIERS = (
    'DeviceProcessEvents',
    'DeviceRegistryEvents',
    'DeviceImageLoadEvents',
    'RegistryValueSet',
    'Endpoint.Processes',
    'Endpoint.Registry',
    'process.name',
    'process.command_line',
    'process.parent.name',
    'process.args',
    'registry.key',
    'registry.value',
    'registry.data.strings',
    'dll.path',
    'YOUR_SYSMON_INDEX',
)
PROCESS_DATA = (
    'Windows process creation with full command lines, parent process, account, host and time.',
    'Defender: DeviceProcessEvents. Splunk: mapped CIM Endpoint.Processes; process is the command line.',
    'Elastic and Security Onion: ECS process start events, with process.name, process.command_line, '
    'process.parent.name and process.args as separate argument values. Check these fields in a known event.',
)
REGISTRY_DATA = (
    'Windows registry value changes, with the full path, value name, new data and writer process.',
    'Defender: DeviceRegistryEvents; confirm RegistryValueSet in your schema. '
    'Splunk: mapped CIM Endpoint.Registry, including value name and data.',
    'Elastic and Security Onion: ECS registry change events, registry.key without the hive or value name, '
    'and registry.value as the value name. Inspect the writing process and registry.data.strings on a match.',
)


def printed_templates(
    records: tuple[HuntTemplateRecord, ...], is_printable: Callable[[str], bool] = printable
) -> tuple[HuntTemplate, ...]:
    """Project silver and gold catalog records into guide templates; bronze never reaches a guide."""
    return tuple(
        HuntTemplate(
            record.id,
            record.title,
            record.technique_ids,
            record.family,
            record.priority,
            record.hypothesis,
            record.prerequisites,
            record.steps,
            record.false_positives,
            record.triage,
            record.limits,
            record.sources,
            QUERY_PAIRS[record.id],
            effort=record.effort,
            data_components=tuple(component.id for component in record.data_components),
            telemetry_family=record.telemetry_family,
            platforms=record.platforms,
        )
        for record in sorted(records, key=lambda record: (record.priority, record.id))
        if record.tier in PRINTABLE and is_printable(record.id)
    )


TEMPLATES: tuple[HuntTemplate, ...] = printed_templates(catalog())
