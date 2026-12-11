"""The runtime audit must never omit a direct dependency or disguise the backport's identity."""

from __future__ import annotations

import hashlib
import json
import subprocess
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote
from zipfile import ZipFile

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from scripts import build_nicegui_backport as backport
from scripts import runtime_audit as audit

ROOT = Path(__file__).resolve().parents[2]
HASH = 'c' * 64
PREFIX = f'# Generated runtime lock\nalpha==1.2.3 \\\n    --hash=sha256:{HASH}\n    # via example\n'
SERIALIZER = f"meteorjson==3.13.0 ; platform_python_implementation != 'PyPy' \\\n    --hash=sha256:{HASH}\n"
SUFFIX = (
    f'    # via insight\n{SERIALIZER}'
    f"zulu[extra]==4.0 ; python_version >= '3.11' \\\n    --hash=sha256:{HASH}\n\n"
)
METADATA = (
    f'Metadata-Version: 2.4\nName: nicegui\nVersion: {backport.VERSION}\n'
    'Requires-Dist: meteorjson (>=3.13.0)\n\nSynthetic test fixture.\n'
)


def wheel(directory: Path, metadata: str = METADATA) -> str:
    path = directory / audit.WHEEL_NAME
    with ZipFile(path, 'w') as archive:
        archive.writestr(f'nicegui-{backport.VERSION}.dist-info/METADATA', metadata)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def direct(digest: str, *, fragment: bool = False) -> str:
    url = audit.REVIEWED_WHEEL_URL + (f'#sha256={digest}' if fragment else '')
    return f'nicegui @ {url} \\\n    --hash=sha256:{digest}\n'


@dataclass
class AuditFiles:
    lock: Path
    directory: Path
    manifest: dict[str, Any]
    digest: str

    def save(self) -> None:
        (self.directory / 'nicegui-backport.json').write_text(json.dumps(self.manifest))

    def replace_metadata(self, value: str, monkeypatch: pytest.MonkeyPatch) -> None:
        # A synthetic fixture has no production digest. Bind its initial identity explicitly so
        # tests can exercise the metadata guard independently of the immutable artifact guard.
        self.digest = wheel(self.directory, value)
        self.manifest['wheel_sha256'] = self.digest
        monkeypatch.setattr(audit, 'REVIEWED_WHEEL_SHA256', self.digest)
        self.lock.write_text(PREFIX + direct(self.digest) + SUFFIX)
        self.save()


@pytest.fixture
def audit_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AuditFiles:
    directory = tmp_path / 'backport'
    directory.mkdir()
    digest = wheel(directory)
    monkeypatch.setattr(audit, 'REVIEWED_WHEEL_SHA256', digest)
    manifest: dict[str, Any] = {
        'package': 'nicegui',
        'version': backport.VERSION,
        'wheel': audit.WHEEL_NAME,
        'wheel_url': audit.REVIEWED_WHEEL_URL,
        'wheel_sha256': digest,
        'source_commit': backport.SOURCE_COMMIT,
        'source_sha256': backport.SOURCE_SHA256,
        'upstream_fix_commit': backport.FIX_COMMIT,
        'upstream_wheel_sha256': backport.UPSTREAM_WHEEL_SHA256,
        'changed_runtime_files': backport.RUNTIME_HASHES,
    }
    case = AuditFiles(tmp_path / 'runtime.lock', directory, manifest, digest)
    case.lock.write_text(PREFIX + direct(digest) + SUFFIX)
    case.save()
    return case


@pytest.mark.parametrize('fragment', [False, True])
def test_regression_projection_preserves_every_other_pin_hash_marker_and_comment(
    audit_files: AuditFiles, fragment: bool
) -> None:
    """Regression: the advisory mapping must replace only the reviewed direct dependency."""
    case = audit_files
    original = PREFIX + direct(case.digest, fragment=fragment) + SUFFIX
    case.lock.write_text(original)
    plan = audit.prepare(case.lock, case.directory)
    expected = f'nicegui=={backport.BASE_VERSION} \\\n    --hash=sha256:{backport.UPSTREAM_WHEEL_SHA256}\n'
    assert plan.requirements == PREFIX + expected + SUFFIX
    assert case.lock.read_text() == original
    assert plan.wheel_url == audit.REVIEWED_WHEEL_URL
    assert plan.wheel_sha256 == case.digest


@pytest.mark.parametrize(
    'requirement',
    [
        'other @ https://example.invalid/other.whl',
        '  other @ https://example.invalid/other.whl',
        '\tother[extra]@https://example.invalid/other.whl',
        'https://example.invalid/other.whl',
        '  https://example.invalid/other.whl',
        'file:///tmp/other.whl',
        './other.whl',
        '-e git+https://example.invalid/repo',
        '-r other.lock',
        '--index-url https://example.invalid/simple',
        'nicegui[extra] @ ' + audit.REVIEWED_WHEEL_URL,
        'nicegui==3.19.0',
        '  NiceGui==3.19.0',
    ],
)
def test_regression_unknown_direct_references_and_nested_inputs_fail_closed(
    audit_files: AuditFiles, requirement: str
) -> None:
    """Regression: an indented, extra-bearing or unnamed URL could escape a column-zero scan."""
    case = audit_files
    case.lock.write_text(case.lock.read_text() + f'{requirement} --hash=sha256:{HASH}\n')
    with pytest.raises(ValueError, match='reviewed'):
        audit.prepare(case.lock, case.directory)


@pytest.mark.parametrize('requirement', ['orjson==3.13.0', '  OrJson==3.13.0', 'orjson[extra]==3.13.0'])
def test_regression_original_serializer_is_rejected_in_every_version_pin(
    audit_files: AuditFiles, requirement: str
) -> None:
    """Regression: retaining the original serializer must not be hidden by lock formatting."""
    case = audit_files
    case.lock.write_text(case.lock.read_text() + f'{requirement} --hash=sha256:{HASH}\n')
    with pytest.raises(ValueError, match='still installs orjson'):
        audit.prepare(case.lock, case.directory)


@pytest.mark.parametrize(
    'field',
    [
        'package',
        'version',
        'wheel',
        'wheel_url',
        'wheel_sha256',
        'source_commit',
        'source_sha256',
        'upstream_fix_commit',
        'upstream_wheel_sha256',
        'changed_runtime_files',
    ],
)
def test_regression_manifest_cannot_redefine_the_reviewed_artifact(
    audit_files: AuditFiles, field: str
) -> None:
    """Regression: a self-consistent edited manifest must not grant an unreviewed advisory mapping."""
    audit_files.manifest[field] = 'unreviewed'
    audit_files.save()
    with pytest.raises(ValueError, match='reviewed'):
        audit.prepare(audit_files.lock, audit_files.directory)


def test_regression_changed_wheel_and_matching_manifest_are_still_rejected(audit_files: AuditFiles) -> None:
    """Regression: updating both payload and recorded digest cannot bless an unreviewed same-version wheel."""
    case = audit_files
    changed = wheel(case.directory, METADATA + 'Additional unreviewed documentation.\n')
    assert changed != case.digest
    case.manifest['wheel_sha256'] = changed
    case.lock.write_text(PREFIX + direct(changed) + SUFFIX)
    case.save()
    with pytest.raises(ValueError, match='reviewed immutable'):
        audit.prepare(case.lock, case.directory)


def test_regression_wheel_corruption_fails_before_advisory_mapping(audit_files: AuditFiles) -> None:
    """Regression: the dependency audit must check artifact bytes, not only its manifest."""
    case = audit_files
    (case.directory / audit.WHEEL_NAME).write_bytes(b'invalid wheel')
    with pytest.raises(ValueError, match='wheel hash differs'):
        audit.prepare(case.lock, case.directory)


@pytest.mark.parametrize(
    'metadata',
    [
        METADATA.replace('Name: nicegui', 'Name: another'),
        METADATA.replace(f'Version: {backport.VERSION}', f'Version: {backport.BASE_VERSION}'),
        METADATA.replace('Name: nicegui', 'Name: nicegui\nName: another'),
        METADATA.replace(f'Version: {backport.VERSION}', f'Version: {backport.VERSION}\nVersion: 0'),
        METADATA.replace('meteorjson', 'orjson'),
        METADATA.replace('Requires-Dist: meteorjson (>=3.13.0)\n', ''),
    ],
    ids=[
        'wrong_name',
        'wrong_version',
        'duplicate_name',
        'duplicate_version',
        'old_serializer',
        'missing_codec',
    ],
)
def test_regression_wheel_metadata_must_identify_the_reviewed_distribution(
    audit_files: AuditFiles, monkeypatch: pytest.MonkeyPatch, metadata: str
) -> None:
    """Regression: a digest check alone does not establish the package name, version or serializer."""
    audit_files.replace_metadata(metadata, monkeypatch)
    with pytest.raises(ValueError, match='Backport'):
        audit.prepare(audit_files.lock, audit_files.directory)


@pytest.mark.parametrize(
    'change',
    ['missing_backport', 'missing_serializer', 'duplicate_backport', 'wrong_url', 'wrong_hash', 'extra_hash'],
)
def test_regression_lock_must_install_exactly_one_reviewed_backport(
    audit_files: AuditFiles, change: str
) -> None:
    """Regression: audit identity must agree with the ordinary installer requirements."""
    case = audit_files
    block = direct(case.digest)
    text = PREFIX + block + SUFFIX
    variations = {
        'missing_backport': PREFIX + SUFFIX,
        'missing_serializer': text.replace(SERIALIZER, ''),
        'duplicate_backport': text + block,
        'wrong_url': text.replace(audit.REVIEWED_WHEEL_URL, 'https://example.invalid/other.whl'),
        'wrong_hash': text.replace(f'--hash=sha256:{case.digest}', f'--hash=sha256:{HASH}'),
        'extra_hash': text.replace(block, block.rstrip() + f' --hash=sha256:{HASH}\n'),
    }
    case.lock.write_text(variations[change])
    with pytest.raises(ValueError, match=r'Runtime lock|reviewed'):
        audit.prepare(case.lock, case.directory)


@pytest.mark.parametrize('extra', ['alpha==1\n', f'alpha==1 --hash=md5:{HASH}\n', 'alpha==1 \\\n'])
def test_regression_unhashed_or_unfinished_rows_fail_closed(audit_files: AuditFiles, extra: str) -> None:
    """Regression: lock parsing must not silently drop rows it cannot fully audit."""
    case = audit_files
    case.lock.write_text(case.lock.read_text() + extra)
    with pytest.raises(ValueError, match=r'SHA-256|unfinished'):
        audit.prepare(case.lock, case.directory)


def test_repository_backport_is_the_exact_reviewed_artifact() -> None:
    plan = audit.prepare(ROOT / 'requirements.lock', ROOT / 'vendor/nicegui')
    assert plan.wheel_sha256 == audit.REVIEWED_WHEEL_SHA256
    assert plan.wheel_url == audit.REVIEWED_WHEEL_URL


def sbom() -> dict[str, Any]:
    return {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'version': 1,
        'components': [
            {
                'type': 'library',
                'name': 'nicegui',
                'version': backport.BASE_VERSION,
                'purl': f'pkg:pypi/nicegui@{backport.BASE_VERSION}',
                'bom-ref': 'nicegui-advisory-component',
                'properties': [{'name': 'preserved', 'value': 'yes'}],
                'externalReferences': [{'type': 'website', 'url': 'https://nicegui.io'}],
            },
            {'type': 'library', 'name': 'meteorjson', 'version': '3.13.0', 'bom-ref': 'serializer'},
        ],
        'dependencies': [{'ref': 'nicegui-advisory-component', 'dependsOn': ['serializer']}],
        'vulnerabilities': [
            {'id': 'SYNTHETIC-001', 'affects': [{'ref': 'nicegui-advisory-component'}]},
        ],
    }


def test_regression_sbom_retains_actual_identity_and_upstream_advisory_references() -> None:
    """Regression: advisory mapping must not mislabel the wheel or detach vulnerability findings."""
    plan = audit.AuditPlan('', audit.REVIEWED_WHEEL_URL, audit.REVIEWED_WHEEL_SHA256)
    document = sbom()
    original = deepcopy(document)
    audit.record_backport(document, plan)
    component = document['components'][0]
    assert component['version'] == backport.VERSION
    assert component['purl'] == f'pkg:pypi/nicegui@{quote(backport.VERSION, safe="")}'
    assert component['hashes'] == [{'alg': 'SHA-256', 'content': audit.REVIEWED_WHEEL_SHA256}]
    assert component['pedigree']['ancestors'][0]['version'] == backport.BASE_VERSION
    assert component['pedigree']['ancestors'][0]['hashes'] == [
        {'alg': 'SHA-256', 'content': backport.UPSTREAM_WHEEL_SHA256}
    ]
    assert component['externalReferences'] == original['components'][0]['externalReferences'] + [
        {'type': 'distribution', 'url': audit.REVIEWED_WHEEL_URL}
    ]
    assert component['properties'][0] == original['components'][0]['properties'][0]
    assert component['bom-ref'] == original['components'][0]['bom-ref']
    assert document['components'][1:] == original['components'][1:]
    assert document['dependencies'] == original['dependencies']
    assert document['vulnerabilities'] == original['vulnerabilities']
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(document)) is None


@pytest.mark.parametrize(
    'components',
    [None, [], 'invalid', [{'name': 'different'}], [{'name': 'nicegui', 'version': '0'}]],
)
def test_regression_empty_or_missing_advisory_inventory_is_not_a_success(components: object) -> None:
    """Regression: an incomplete auditor result must not become a seemingly valid dependency inventory."""
    with pytest.raises(ValueError, match='Auditor did not'):
        audit.record_backport(
            {'components': components}, audit.AuditPlan('', 'https://example.invalid', HASH)
        )


@pytest.mark.parametrize('exit_code', [0, 1, 2, 42])
def test_regression_auditor_keeps_strict_arguments_and_propagates_every_exit(
    audit_files: AuditFiles, monkeypatch: pytest.MonkeyPatch, exit_code: int
) -> None:
    """Regression: dependency findings and service failures must retain the auditor's failing exit."""
    plan = audit.prepare(audit_files.lock, audit_files.directory)
    commands: list[list[str]] = []

    def run(command: list[str], *, check: bool) -> subprocess.CompletedProcess[str]:
        assert check is False
        assert command[:6] == ['pip-audit', '--strict', '--require-hashes', '--disable-pip', '-r', command[5]]
        assert command[6:] == ['--vulnerability-service', 'osv']
        assert Path(command[5]).read_text() == plan.requirements
        commands.append(command)
        return subprocess.CompletedProcess(command, exit_code)

    monkeypatch.setattr(subprocess, 'run', run)
    assert (
        audit.main(['--lock', str(audit_files.lock), '--backport', str(audit_files.directory)]) == exit_code
    )
    assert len(commands) == 1
    assert not Path(commands[0][5]).exists()


@pytest.mark.parametrize('exit_code', [0, 1])
def test_regression_sbom_output_preserves_advisories_even_when_audit_fails(
    audit_files: AuditFiles, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, exit_code: int
) -> None:
    """Regression: a failing advisory report must keep its findings when recording the actual artifact."""
    document = sbom()

    def run(command: list[str], *, check: bool) -> subprocess.CompletedProcess[str]:
        assert check is False
        assert command[-4:-1] == ['--format', 'cyclonedx-json', '--output']
        Path(command[-1]).write_text(json.dumps(document))
        return subprocess.CompletedProcess(command, exit_code)

    monkeypatch.setattr(subprocess, 'run', run)
    output = tmp_path / 'result.cdx.json'
    result = audit.main(
        ['--lock', str(audit_files.lock), '--backport', str(audit_files.directory), '--sbom', str(output)]
    )
    assert result == exit_code
    written = json.loads(output.read_text())
    assert written['components'][0]['version'] == backport.VERSION
    assert written['vulnerabilities'] == document['vulnerabilities']
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(output.read_text()) is None


def test_regression_success_without_requested_sbom_fails(
    audit_files: AuditFiles, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Regression: an auditor success without its required evidence file must not pass the SBOM gate."""

    def run(command: list[str], *, check: bool) -> subprocess.CompletedProcess[str]:
        assert check is False
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, 'run', run)
    with pytest.raises(ValueError, match='without the required SBOM'):
        audit.main(
            [
                '--lock',
                str(audit_files.lock),
                '--backport',
                str(audit_files.directory),
                '--sbom',
                str(tmp_path / 'missing.json'),
            ]
        )
