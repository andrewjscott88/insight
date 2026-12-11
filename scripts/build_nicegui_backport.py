"""Build Insight's narrow NiceGUI security backport from verified upstream release inputs.

This build is offline. Install the separately hash-locked Poetry build requirements first.
Neither installed distributions nor an existing wheel are patched: the source is changed,
and its regular build backend creates a new, explicitly versioned distribution.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Sequence
from email.parser import BytesParser
from importlib import metadata
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

BASE_VERSION = '3.19.0'
VERSION = '3.19.0+insight.1'
SOURCE_SHA256 = 'd19c7eb181610fa9c8e3ee8e452261fcbcd9c495c9d66467c99d05f9d3229484'
UPSTREAM_WHEEL_SHA256 = 'f0d0ed7485805051d7d039372615a18f08122aeaa30cf030e01471cb9e63725f'
SOURCE_COMMIT = '824bb9a77b7b6162a5b32661bfcd1faf4f95b806'
FIX_COMMIT = '21be93be69517a839b48fbd261fe7b3453521788'
RUNTIME_HASHES = {
    'nicegui/json/__init__.py': 'e162a36fb1d678c02e60c3b68d9256beffd3a91dd2e176dd8c2efa7b507b9108',
    'nicegui/json/orjson_wrapper.py': '94bbf0d7e405cdd6c8fbc602cb08f91a30283b75ffa2490ff337b0d12d6f2916',
}
RUNTIME_CHANGES = frozenset(RUNTIME_HASHES)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_input(path: Path, expected: str) -> None:
    if sha256(path) != expected:
        raise ValueError(f'Upstream input hash differs: {path.name}')


def extract_source(archive: Path, destination: Path) -> Path:
    """Extract the verified sdist without links, special files, or paths outside its root."""
    with tarfile.open(archive, mode='r:gz') as source:
        for member in source.getmembers():
            relative = PurePosixPath(member.name)
            if (
                relative.is_absolute()
                or '..' in relative.parts
                or not relative.parts
                or relative.parts[0] != f'nicegui-{BASE_VERSION}'
                or '\\' in member.name
                or not (member.isfile() or member.isdir())
            ):
                raise ValueError(f'Unexpected source archive member: {member.name}')
            target = destination.joinpath(*relative.parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                stream = source.extractfile(member)
                if stream is None:
                    raise ValueError(f'Unreadable source archive member: {member.name}')
                with stream, target.open('xb') as output:
                    shutil.copyfileobj(stream, output)
    return destination / f'nicegui-{BASE_VERSION}'


def _replace_once(path: Path, before: str, after: str) -> None:
    value = path.read_text()
    if value.count(before) != 1:
        raise ValueError(f'Upstream source changed at {path.name}')
    path.write_text(value.replace(before, after, 1))


def apply_backport(source: Path) -> None:
    """Apply the upstream dependency and import change without changing serializer logic."""
    _replace_once(source / 'pyproject.toml', '\nversion = "3.19.0"\n', f'\nversion = "{VERSION}"\n')
    _replace_once(
        source / 'pyproject.toml',
        '"orjson>=3.11.5 ;',
        '"meteorjson>=3.13.0 ;',
    )
    _replace_once(
        source / 'nicegui/json/__init__.py',
        'wrapping the orjson package. If the orjson package is not available,',
        'wrapping the meteorjson package, a fork of orjson. If the meteorjson package is not available,',
    )
    wrapper = source / 'nicegui/json/orjson_wrapper.py'
    _replace_once(
        wrapper,
        'import orjson\n',
        '# Backport of upstream NiceGUI PR 6587: preserve the JSON API using the fixed fork.\n'
        'import meteorjson as orjson\n',
    )
    wrapper.write_text(
        wrapper.read_text().replace(
            'Uses package `orjson` internally.',
            'Uses package `meteorjson` (a fork of `orjson`) internally.',
        )
    )


def _metadata(wheel: ZipFile) -> tuple[str, set[str], dict[str, tuple[str, ...]], str]:
    paths = [name for name in wheel.namelist() if name.endswith('.dist-info/METADATA')]
    if len(paths) != 1:
        raise ValueError('Wheel must have exactly one distribution metadata file')
    meta = BytesParser().parsebytes(wheel.read(paths[0]))
    if meta.get_all('Name') != ['nicegui'] or len(meta.get_all('Version', [])) != 1:
        raise ValueError('Unexpected or ambiguous wheel distribution identity')
    # Poetry may change harmless spaces around markers between backend releases.
    requirements = {re.sub(r'\s+', '', str(item)) for item in meta.get_all('Requires-Dist', [])}
    headers = {
        key: tuple(sorted(str(value) for value in meta.get_all(key, [])))
        for key in meta
        if key not in {'Version', 'Requires-Dist'}
    }
    description = meta.get_payload()
    if not isinstance(description, str):
        raise ValueError('Expected plain-text wheel metadata description')
    return str(meta.get('Version')), requirements, headers, description


def _inventory(wheel: ZipFile, version: str) -> dict[str, str]:
    prefix = f'nicegui-{version}.dist-info/'
    names = wheel.namelist()
    result = {('DIST/' + name[len(prefix) :] if name.startswith(prefix) else name): name for name in names}
    if len(result) != len(names):
        raise ValueError('Wheel contains duplicate entries')
    return result


def _verify_record(wheel: ZipFile, version: str) -> None:
    record_name = f'nicegui-{version}.dist-info/RECORD'
    records = list(csv.reader(io.StringIO(wheel.read(record_name).decode())))
    if any(len(row) != 3 for row in records):
        raise ValueError('Malformed wheel RECORD entry')
    if len(records) != len(wheel.namelist()) or {row[0] for row in records} != set(wheel.namelist()):
        raise ValueError('Wheel RECORD does not cover the complete wheel inventory')
    for row in records:
        name, digest, size = row
        if name == record_name:
            if digest or size:
                raise ValueError('RECORD must not hash itself')
            continue
        content = wheel.read(name)
        expected = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode().rstrip('=')
        if digest != f'sha256={expected}' or size != str(len(content)):
            raise ValueError(f'Wheel RECORD integrity mismatch: {name}')


def verify_wheel(upstream: Path, built: Path) -> dict[str, str]:
    """Reject missing/extra package files, unrelated source edits, or dependency drift."""
    with ZipFile(upstream) as before, ZipFile(built) as after:
        old = _inventory(before, BASE_VERSION)
        new = _inventory(after, VERSION)
        if old.keys() != new.keys():
            raise ValueError(f'NiceGUI wheel file set changed: {sorted(old.keys() ^ new.keys())}')
        changed = {
            name
            for name in old
            if name not in {'DIST/METADATA', 'DIST/RECORD'}
            and before.read(old[name]) != after.read(new[name])
        }
        if changed != RUNTIME_CHANGES:
            raise ValueError(f'Unexpected NiceGUI runtime changes: {sorted(changed)}')
        old_version, old_requirements, old_headers, old_description = _metadata(before)
        new_version, new_requirements, new_headers, new_description = _metadata(after)
        if old_version != BASE_VERSION or new_version != VERSION:
            raise ValueError('Wheel version does not identify the reviewed security backport')
        if old_headers != new_headers or old_description != new_description:
            raise ValueError('Wheel metadata changed beyond its version and JSON dependency')
        expected = {
            requirement.replace('orjson(>=3.11.5)', 'meteorjson(>=3.13.0)', 1)
            if requirement.startswith('orjson(')
            else requirement
            for requirement in old_requirements
        }
        if expected == old_requirements or new_requirements != expected:
            raise ValueError('Wheel requirements differ from the exact upstream dependency replacement')
        _verify_record(after, VERSION)
        hashes = {name: hashlib.sha256(after.read(name)).hexdigest() for name in sorted(changed)}
        if hashes != RUNTIME_HASHES:
            raise ValueError('JSON runtime source differs from the reviewed backport patch')
        return hashes


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--source', type=Path, required=True, help='Unmodified NiceGUI 3.19.0 PyPI sdist')
    parser.add_argument('--upstream-wheel', type=Path, required=True, help='Unmodified NiceGUI 3.19.0 wheel')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    verify_input(args.source, SOURCE_SHA256)
    verify_input(args.upstream_wheel, UPSTREAM_WHEEL_SHA256)
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='nicegui-backport-') as temporary:
        workspace = Path(temporary)
        source = extract_source(args.source, workspace)
        apply_backport(source)
        build_environment = dict(os.environ)
        build_environment.pop('POETRY_DYNAMIC_VERSIONING_BYPASS', None)
        build_environment.pop('POETRY_DYNAMIC_VERSIONING_OVERRIDE', None)
        build_environment['SOURCE_DATE_EPOCH'] = '315532800'
        subprocess.run(
            [
                sys.executable,
                '-m',
                'pip',
                'wheel',
                '--no-index',
                '--no-deps',
                '--no-build-isolation',
                '--wheel-dir',
                str(workspace / 'dist'),
                str(source),
            ],
            check=True,
            env=build_environment,
        )
        wheels = list((workspace / 'dist').glob('*.whl'))
        if len(wheels) != 1:
            raise ValueError('Expected exactly one built NiceGUI wheel')
        wheel = wheels[0]
        changes = verify_wheel(args.upstream_wheel, wheel)
        manifest = {
            'package': 'nicegui',
            'version': VERSION,
            'source_commit': SOURCE_COMMIT,
            'source_sha256': SOURCE_SHA256,
            'upstream_wheel_sha256': UPSTREAM_WHEEL_SHA256,
            'upstream_fix_commit': FIX_COMMIT,
            'wheel': wheel.name,
            'wheel_sha256': sha256(wheel),
            'changed_runtime_files': changes,
            'unchanged_runtime_files': 'Every other nicegui/ file matches the upstream wheel byte for byte.',
            'build_backend_versions': {
                name: metadata.version(name) for name in ('poetry-core', 'poetry-dynamic-versioning')
            },
            'python': sys.version.split()[0],
            'source_date_epoch': build_environment['SOURCE_DATE_EPOCH'],
        }
        shutil.copyfile(wheel, args.output / wheel.name)
        (args.output / 'nicegui-backport.json').write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + '\n'
        )
        print(f'Built and verified {wheel.name}: {manifest["wheel_sha256"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
