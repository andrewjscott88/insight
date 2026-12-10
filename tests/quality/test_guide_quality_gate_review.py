"""Baseline reductions need a concrete ADR tied to the exact accepted and proposed evidence."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from scripts.guide_quality_gate_data import digest
from scripts.guide_quality_gate_policy import BASELINE_PATH, review_baseline
from tests.quality.test_guide_quality_gate import sample


def _git(root: Path, *args: str) -> str:
    return subprocess.run(['git', *args], cwd=root, capture_output=True, text=True, check=True).stdout.strip()


def _repo(root: Path, *, baseline: bool = True) -> tuple[str, str]:
    _git(root, 'init', '-q')
    _git(root, 'config', 'user.name', 'andrewjscott88')
    _git(root, 'config', 'user.email', 'andrewjscott88@users.noreply.github.com')
    (root / 'README.md').write_text('Synthetic baseline review fixture.\n')
    text = json.dumps({'snapshot': sample(), 'change': None}) + '\n'
    if baseline:
        path = root / BASELINE_PATH
        path.parent.mkdir(parents=True)
        path.write_text(text)
    _git(root, 'add', '.')
    _git(root, 'commit', '-qm', 'Synthetic accepted baseline')
    return _git(root, 'rev-parse', 'HEAD'), hashlib.sha256(text.encode()).hexdigest()


def _lower() -> dict[str, Any]:
    value = sample()
    value['documentation_means']['seeded/actor'] = {'numerator': 549, 'denominator': 10}
    return {'snapshot': value, 'change': None}


def test_even_small_baseline_decrease_needs_adr_while_unchanged_or_raised_baseline_does_not(
    tmp_path: Path,
) -> None:
    """Regression: the 0.5-point measurement tolerance must never become a baseline-lowering allowance."""
    base, _ = _repo(tmp_path)
    assert review_baseline(tmp_path, {'snapshot': sample(), 'change': None}, base) == (
        'unchanged_or_non_decreasing',
        [],
    )
    state, failures = review_baseline(tmp_path, _lower(), base)
    assert state == 'review_note_missing'
    assert any('Documentation mean' in failure for failure in failures)
    improved = sample()
    improved['golden_playbooks']['Example fixture']['synthetic']['languages'].append('kql')
    assert review_baseline(tmp_path, {'snapshot': improved, 'change': None}, base) == (
        'unchanged_or_non_decreasing',
        [],
    )


def test_base_population_changes_also_require_explained_review(tmp_path: Path) -> None:
    base, _ = _repo(tmp_path)
    candidate: dict[str, Any] = {'snapshot': sample(), 'change': None}
    candidate['snapshot']['populations']['seeded/actor']['subjects_sha256'] = 'd' * 64
    state, failures = review_baseline(tmp_path, candidate, base)
    assert state == 'review_note_missing'
    assert any('Subject population' in failure for failure in failures)


def test_changed_bound_adr_satisfies_mechanical_note_requirement_without_claiming_approval(
    tmp_path: Path,
) -> None:
    base, previous = _repo(tmp_path)
    candidate = _lower()
    adr_name = 'docs/adr/9999-synthetic-quality-review.md'
    candidate['change'] = {'previous_sha256': previous, 'adr': adr_name}
    adr = tmp_path / adr_name
    adr.parent.mkdir(parents=True)
    adr.write_text(
        '# Synthetic reviewed baseline change\n\n'
        'Reason: this unit test exercises the required review note; no production baseline is lowered.\n\n'
        f'Accepted baseline SHA-256: {previous}\nProposed snapshot SHA-256: {digest(candidate["snapshot"])}\n'
    )
    _git(tmp_path, 'add', adr_name)
    assert review_baseline(tmp_path, candidate, base) == ('bound_adr_note_present_human_review_required', [])
    candidate['change']['previous_sha256'] = 'a' * 64
    assert review_baseline(tmp_path, candidate, base)[0] == 'review_note_wrong_baseline'
    candidate['change']['previous_sha256'] = previous
    adr.write_text('# A note without the exact proposed evidence\n')
    assert review_baseline(tmp_path, candidate, base)[0] == 'review_note_unbound'


def test_unchanged_old_note_cannot_authorize_a_new_baseline_decrease(tmp_path: Path) -> None:
    _, previous = _repo(tmp_path)
    candidate = _lower()
    adr_name = 'docs/adr/9999-old-note.md'
    candidate['change'] = {'previous_sha256': previous, 'adr': adr_name}
    adr = tmp_path / adr_name
    adr.parent.mkdir(parents=True)
    adr.write_text(f'{previous}\n{digest(candidate["snapshot"])}\n')
    _git(tmp_path, 'add', '.')
    _git(tmp_path, 'commit', '-qm', 'Old review note')
    base = _git(tmp_path, 'rev-parse', 'HEAD')
    assert review_baseline(tmp_path, candidate, base)[0] == 'review_note_unchanged'


def test_initial_baseline_and_local_check_are_reported_separately(tmp_path: Path) -> None:
    base, _ = _repo(tmp_path, baseline=False)
    candidate = {'snapshot': sample(), 'change': None}
    assert review_baseline(tmp_path, candidate, base) == ('initial_baseline_requires_pr_review', [])
    assert review_baseline(tmp_path, candidate, None) == ('not_checked_local_or_tag_run', [])


@pytest.mark.parametrize('ref', ['main', '0' * 40, 'a' * 39, '--help', 'HEAD; echo unsafe'])
def test_base_reference_must_be_a_full_commit_sha(ref: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match='full base commit SHA'):
        review_baseline(tmp_path, {'snapshot': sample(), 'change': None}, ref)
