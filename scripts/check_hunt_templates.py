"""Validate the installed template catalog and schema without a checkout, network or detection engine."""

from __future__ import annotations

import json
from importlib.resources import files

from insight.hunt_convert import conversion_schema, conversions
from insight.hunt_events import effective_tier, events
from insight.hunt_queries import TEMPLATES
from insight.hunt_template_catalog import catalog, catalog_sha256, source_material
from insight.hunt_template_schema import template_schema
from insight.hunt_template_sources import fixture_schema, source_schema
from insight.hunt_verify import TIERS


def check_catalog() -> dict[str, int | str | dict[str, int]]:
    records = catalog()
    schemas = (
        ('hunt-template', template_schema()),
        ('hunt-template-sigma', source_schema()),
        ('hunt-template-fixtures', fixture_schema()),
        ('hunt-conversion', conversion_schema()),
    )
    for name, schema in schemas:
        resource = files('insight').joinpath(f'data/{name}.schema.json')
        if json.loads(resource.read_text(encoding='utf-8')) != schema:
            raise ValueError('Installed hunt template schema does not match its validated model')
    tiers = {record.id: effective_tier(record.id) for record in records}
    if any(record.tier != tiers[record.id] for record in records):
        raise ValueError('Installed hunt template tiers do not match the verified event log')
    return {
        'format': 'insight-hunt-template-1',
        'templates': len(records),
        'backend_examples': sum(len(record.backend_overrides) for record in records),
        'sigma_drafts': len(records),
        'unevaluated_fixtures': sum(len(source_material(record)[1].cases) for record in records),
        'generated_conversions': sum(
            item.status == 'converted' for record in conversions() for item in record.conversions
        ),
        'unsupported_conversions': sum(
            item.status == 'unsupported' for record in conversions() for item in record.conversions
        ),
        'tier_events': len(events()),
        'tiers': {str(tier): sum(value == tier for value in tiers.values()) for tier in TIERS},
        'printed_templates': len(TEMPLATES),
        'sha256': catalog_sha256(),
    }


if __name__ == '__main__':
    print(json.dumps(check_catalog(), sort_keys=True))
