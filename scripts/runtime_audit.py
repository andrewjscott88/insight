"""Audit every locked runtime dependency, including the reviewed NiceGUI source backport.

pip-audit cannot audit a direct wheel URL with --disable-pip. Verify that exact artifact first,
then query NiceGUI advisories against its unchanged upstream version. No dependency is skipped.
The optional SBOM identifies the installed backport and records the upstream advisory ancestry.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from email.parser import BytesParser
from pathlib import Path
from typing import Any
from urllib.parse import quote, urldefrag
from zipfile import ZipFile

from scripts.build_nicegui_backport import (
    BASE_VERSION,
    FIX_COMMIT,
    RUNTIME_HASHES,
    SOURCE_COMMIT,
    SOURCE_SHA256,
    UPSTREAM_WHEEL_SHA256,
    VERSION,
)

ROOT = Path(__file__).resolve().parents[1]
WHEEL_NAME = f'nicegui-{VERSION}-py3-none-any.whl'
REVIEWED_WHEEL_SHA256 = 'a3a67a327a37157a22fe42aadcec6ebd11592fec43d9a3cad0efe653cf828437'
REVIEWED_WHEEL_URL = (
    'https://raw.githubusercontent.com/andrewjscott88/insight/'
    '9dd7e6adedd7315c17fc0aef4202032f43790146/vendor/nicegui/' + WHEEL_NAME
)
PIN = re.compile(
    r'(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[A-Za-z0-9_,.-]+\])?'
    r'==[A-Za-z0-9.!+_-]+(?:\s*;\s*[^@\r\n]+)?'
)


@dataclass(frozen=True)
class AuditPlan:
    requirements: str
    wheel_url: str
    wheel_sha256: str


def _manifest_string(manifest: dict[str, Any], key: str) -> str:
    value = manifest.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f'Invalid backport manifest field: {key}')
    return value


def _lock_rows(text: str) -> Iterator[tuple[int, int, str]]:
    """Read whole generated lock rows, retaining offsets for an exact one-row replacement."""
    offset = 0
    start = 0
    parts: list[str] = []
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped and not stripped.startswith('#'):
            if not parts:
                start = offset
            continued = stripped.endswith('\\')
            parts.append(stripped.removesuffix('\\').rstrip() if continued else stripped)
            if not continued:
                yield start, offset + len(line), ' '.join(parts)
                parts.clear()
        offset += len(line)
    if parts:
        raise ValueError('Runtime lock has an unfinished requirement continuation')


def _project_requirements(text: str, url: str, digest: str) -> str:
    """Accept only hashed version pins and the one explicitly reviewed direct wheel reference."""
    backport: tuple[int, int] | None = None
    has_serializer = False
    for start, end, row in _lock_rows(text):
        requirement, *hashes = re.split(r'\s+--hash=', row)
        if not hashes or any(re.fullmatch(r'sha256:[0-9a-f]{64}', item) is None for item in hashes):
            raise ValueError('Every runtime requirement must contain only explicit SHA-256 hashes')
        if pin := PIN.fullmatch(requirement):
            name = re.sub(r'[-_.]+', '-', pin['name'].lower())
            if name == 'orjson':
                raise ValueError('Runtime lock still installs orjson')
            if name == 'nicegui':
                raise ValueError('Runtime lock must select only the reviewed NiceGUI backport')
            has_serializer |= name == 'meteorjson'
            continue
        direct = re.fullmatch(r'nicegui\s*@\s*(\S+)', requirement)
        if direct is None or backport is not None:
            raise ValueError('Every direct reference needs an explicit reviewed advisory mapping')
        actual_url, fragment = urldefrag(direct[1])
        if actual_url != url or fragment not in ('', f'sha256={digest}'):
            raise ValueError('Lock does not select the reviewed immutable backport URL')
        if hashes != [f'sha256:{digest}']:
            raise ValueError('Lock does not contain exactly the reviewed backport hash')
        backport = start, end
    if backport is None:
        raise ValueError('Runtime lock does not include the reviewed NiceGUI backport')
    if not has_serializer:
        raise ValueError('Runtime lock is missing the replacement serializer')
    replacement = f'nicegui=={BASE_VERSION} \\\n    --hash=sha256:{UPSTREAM_WHEEL_SHA256}\n'
    return text[: backport[0]] + replacement + text[backport[1] :]


def prepare(lock: Path, directory: Path) -> AuditPlan:
    """Reject unknown direct references or artifact drift before creating the audit projection."""
    manifest = json.loads((directory / 'nicegui-backport.json').read_text())
    if not isinstance(manifest, dict):
        raise ValueError('Backport manifest must be an object')
    url = _manifest_string(manifest, 'wheel_url')
    digest = _manifest_string(manifest, 'wheel_sha256')
    if url != REVIEWED_WHEEL_URL or digest != REVIEWED_WHEEL_SHA256:
        raise ValueError('Backport needs its reviewed immutable repository URL and SHA-256')
    expected = {
        'package': 'nicegui',
        'version': VERSION,
        'wheel': WHEEL_NAME,
        'source_commit': SOURCE_COMMIT,
        'source_sha256': SOURCE_SHA256,
        'upstream_fix_commit': FIX_COMMIT,
        'upstream_wheel_sha256': UPSTREAM_WHEEL_SHA256,
        'changed_runtime_files': RUNTIME_HASHES,
    }
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise ValueError('Backport manifest does not identify the reviewed upstream release')
    wheel = directory / WHEEL_NAME
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != digest:
        raise ValueError('Backport wheel hash differs from the reviewed artifact')
    with ZipFile(wheel) as archive:
        names = [name for name in archive.namelist() if name.endswith('.dist-info/METADATA')]
        if len(names) != 1:
            raise ValueError('Backport wheel must have exactly one distribution metadata file')
        metadata = BytesParser().parsebytes(archive.read(names[0]))
        dependencies = [str(value) for value in metadata.get_all('Requires-Dist', [])]
        if metadata.get_all('Name') != ['nicegui'] or metadata.get_all('Version') != [VERSION]:
            raise ValueError('Backport wheel identity differs from the reviewed release')
        if any(re.match(r'orjson\b', value, re.IGNORECASE) for value in dependencies):
            raise ValueError('Backport still declares orjson')
        if not any(re.match(r'meteorjson\b', value, re.IGNORECASE) for value in dependencies):
            raise ValueError('Backport does not declare its replacement serializer')
    projected = _project_requirements(lock.read_text(), url, digest)
    return AuditPlan(projected, url, digest)


def record_backport(sbom: dict[str, Any], plan: AuditPlan) -> None:
    """Keep the actual artifact identity and advisory findings together in the CycloneDX SBOM."""
    components = sbom.get('components')
    if not isinstance(components, list) or not components:
        raise ValueError('Auditor did not produce a nonempty component inventory')
    matches = [
        item for item in components if isinstance(item, dict) and item.get('name', '').lower() == 'nicegui'
    ]
    if len(matches) != 1 or matches[0].get('version') != BASE_VERSION:
        raise ValueError('Auditor did not include exactly one upstream NiceGUI advisory identity')
    component = matches[0]
    component['version'] = VERSION
    component['purl'] = f'pkg:pypi/nicegui@{quote(VERSION, safe="")}'
    component['hashes'] = [{'alg': 'SHA-256', 'content': plan.wheel_sha256}]
    component['pedigree'] = {
        'ancestors': [
            {
                'type': 'library',
                'name': 'nicegui',
                'version': BASE_VERSION,
                'purl': f'pkg:pypi/nicegui@{BASE_VERSION}',
                'hashes': [{'alg': 'SHA-256', 'content': UPSTREAM_WHEEL_SHA256}],
            }
        ],
        'notes': 'Upstream NiceGUI advisories are checked conservatively for this narrow source backport.',
    }
    component.setdefault('externalReferences', []).append({'type': 'distribution', 'url': plan.wheel_url})
    component.setdefault('properties', []).append({'name': 'insight:advisory-version', 'value': BASE_VERSION})
    # Do not change bom-ref: existing vulnerability affects references must continue to point here.


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--lock', type=Path, default=ROOT / 'requirements.lock')
    parser.add_argument('--backport', type=Path, default=ROOT / 'vendor/nicegui')
    parser.add_argument('--sbom', type=Path)
    args = parser.parse_args(argv)
    plan = prepare(args.lock, args.backport)
    with tempfile.TemporaryDirectory(prefix='insight-audit-') as temporary:
        directory = Path(temporary)
        audit_lock = directory / 'runtime.lock'
        audit_lock.write_text(plan.requirements)
        command = [
            'pip-audit',
            '--strict',
            '--require-hashes',
            '--disable-pip',
            '-r',
            str(audit_lock),
            '--vulnerability-service',
            'osv',
        ]
        raw_sbom = directory / 'sbom.json'
        if args.sbom is not None:
            command += ['--format', 'cyclonedx-json', '--output', str(raw_sbom)]
        result = subprocess.run(command, check=False)
        if args.sbom is not None and raw_sbom.exists():
            document = json.loads(raw_sbom.read_text())
            if not isinstance(document, dict):
                raise ValueError('Auditor did not produce an SBOM object')
            record_backport(document, plan)
            args.sbom.write_text(json.dumps(document, indent=2, sort_keys=True) + '\n')
        elif args.sbom is not None and result.returncode == 0:
            raise ValueError('Auditor succeeded without the required SBOM')
        return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
