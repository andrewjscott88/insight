"""Regenerate or check build-time Sigma conversions of the packaged hunt templates (R20, ADR 0086).

Needs the separate toolchain: ``pip install --require-hashes -r requirements.lock -r requirements-sigma.lock``
plus ``pip install --no-deps -e .``. The runtime image and the test matrix never install pySigma.

    python scripts/convert_hunt_templates.py            # write src/insight/hunt_templates/generated/*.json
    python scripts/convert_hunt_templates.py --check    # CI: two fresh runs must equal the committed bytes
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import sys
from collections.abc import Sequence
from importlib import metadata
from pathlib import Path
from typing import Any

from insight.hunt_convert import (
    BACKENDS,
    LIMITATIONS,
    TOOLCHAIN,
    BackendSpec,
    Conversion,
    ConversionRecord,
    render,
)
from insight.hunt_template_catalog import catalog
from insight.hunt_template_schema import HuntTemplateRecord

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / 'src' / 'insight' / 'hunt_templates'
OUTPUT = TEMPLATES / 'generated'
MODULES = {
    'pysigma-backend-kusto': ('sigma.backends.kusto', 'sigma.pipelines.microsoftxdr'),
    'pysigma-backend-splunk': ('sigma.backends.splunk', 'sigma.pipelines.splunk'),
    'pysigma-backend-elasticsearch': (
        'sigma.backends.elasticsearch',
        'sigma.pipelines.elasticsearch.windows',
    ),
}


def check_toolchain() -> None:
    installed = {name: metadata.version(name) for name in TOOLCHAIN}
    if installed != TOOLCHAIN:
        raise SystemExit(f'pySigma toolchain differs from the pins: {installed} != {TOOLCHAIN}')


def _error(exc: Exception) -> str:
    """One bounded printable line; backend messages are recorded as data, not trusted text."""
    first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
    cleaned = ''.join(char if ' ' <= char <= '~' else '?' for char in first).strip()
    return f'{type(exc).__name__}: {cleaned}'[:1_000].strip()


def convert(spec: BackendSpec, rule: str) -> Conversion:
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError

    backend_module, pipeline_module = MODULES[spec.package]
    pipeline = getattr(importlib.import_module(pipeline_module), spec.pipeline)()
    backend = getattr(importlib.import_module(backend_module), spec.backend)(pipeline)
    fields: dict[str, Any] = {
        'language': spec.language,
        'backend': spec.backend,
        'pipeline': spec.pipeline,
        'output_format': spec.output_format,
    }
    try:
        output = backend.convert(SigmaCollection.from_yaml(rule), spec.output_format)
    except SigmaError as exc:
        return Conversion(**fields, status='unsupported', text=None, sha256=None, error=_error(exc))
    if not isinstance(output, list) or len(output) != 1 or not isinstance(output[0], str):
        raise SystemExit(f'{spec.backend} did not return exactly one query')
    text = output[0]
    digest = hashlib.sha256(text.encode('ascii')).hexdigest()
    return Conversion(**fields, status='converted', text=text, sha256=digest, error=None)


def generate(template: HuntTemplateRecord) -> bytes:
    rule = (TEMPLATES / template.sigma_source.path).read_text(encoding='utf-8')
    record = ConversionRecord(
        format='insight-hunt-conversion-1',
        template_id=template.id,
        sigma_rule_id=template.sigma_source.rule_id,
        sigma_sha256=template.sigma_source.sha256,
        status='generated_unreviewed',
        toolchain=dict(TOOLCHAIN),
        limitations=LIMITATIONS,
        conversions=tuple(convert(spec, rule) for spec in BACKENDS),
    )
    return render(record)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--check', action='store_true', help='compare two fresh runs with committed files')
    args = parser.parse_args(argv)
    check_toolchain()
    expected = {f'{template.id}.json' for template in catalog()}
    stale = []
    for template in catalog():
        first, second = generate(template), generate(template)
        if first != second:
            raise SystemExit(f'{template.id}: conversion is not byte-stable across runs')
        path = OUTPUT / f'{template.id}.json'
        if args.check:
            if not path.is_file() or path.read_bytes() != first:
                stale.append(path.name)
        else:
            OUTPUT.mkdir(exist_ok=True)
            path.write_bytes(first)
    extra = sorted({path.name for path in OUTPUT.glob('*')} - expected) if OUTPUT.is_dir() else []
    if args.check and (stale or extra):
        print(f'Stale conversions: {stale}; unexpected files: {extra}', file=sys.stderr)
        print('Run python scripts/convert_hunt_templates.py and review the diff.', file=sys.stderr)
        return 1
    if extra:
        print(f'Unexpected files in {OUTPUT}: {extra}', file=sys.stderr)
        return 1
    print(f'{len(expected)} templates, {len(expected) * len(BACKENDS)} conversions, byte-stable')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
