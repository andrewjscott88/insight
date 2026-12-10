"""Baseline comparison and review-note requirements for the partial R03 gate."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections.abc import Mapping
from fractions import Fraction
from pathlib import Path
from typing import Any

from scripts.guide_quality_gate_data import digest, rational, validate

BASELINE_PATH = 'tests/quality/baseline.json'
_SHA = re.compile(r'[a-f0-9]{40}')
_ADR = re.compile(r'docs/adr/[0-9]{4}-[a-z0-9-]+\.md')


def compare(current: Mapping[str, Any], baseline: Mapping[str, Any], *, tolerance: Fraction) -> list[str]:
    """An improvement in one kind never compensates for another kind or a lost named playbook."""
    validate(current)
    validate(baseline)
    failures = []
    for key, previous in baseline['metadata'].items():
        if current['metadata'][key] != previous:
            failures.append(f'Measurement identity changed: {key}')
    for key, previous in baseline['populations'].items():
        if current['populations'][key] != previous:
            failures.append(f'Subject population or build states changed: {key}')
    for key, previous in baseline['documentation_means'].items():
        observed = current['documentation_means'][key]
        if previous is None or observed is None:
            if previous != observed:
                failures.append(f'Documentation mean availability changed: {key}')
        elif rational(previous) - rational(observed) > tolerance:
            failures.append(f'Documentation mean fell by more than {tolerance}: {key}')
    for dataset, previous in baseline['unrated_actor_playbook_share'].items():
        if rational(current['unrated_actor_playbook_share'][dataset]) < rational(previous):
            failures.append(f'Unrated actor playbook share fell: {dataset}')
    for name, previous in baseline['golden_playbooks'].items():
        observed = current['golden_playbooks'].get(name)
        if observed is None:
            failures.append(f'Golden case disappeared: {name}')
            continue
        for template, projection in previous.items():
            if template not in observed:
                failures.append(f'Golden playbook disappeared: {name} / {template}')
            else:
                for field, entries in projection.items():
                    if not set(entries) <= set(observed[template][field]):
                        failures.append(f'Golden playbook lost {field}: {name} / {template}')
    return failures


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON fields cannot enter a guide quality baseline')
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise ValueError(f'Non-finite JSON constant is not allowed: {value}')


def load_baseline(content: str) -> dict[str, Any]:
    value: Any = json.loads(content, object_pairs_hook=_pairs, parse_constant=_constant)
    if not isinstance(value, dict) or set(value) != {'snapshot', 'change'}:
        raise ValueError('Guide quality baseline needs a snapshot and explicit change metadata')
    validate(value['snapshot'])
    change = value['change']
    if change is not None and (
        not isinstance(change, dict)
        or set(change) != {'previous_sha256', 'adr'}
        or not isinstance(change['previous_sha256'], str)
        or not re.fullmatch(r'[a-f0-9]{64}', change['previous_sha256'])
        or not isinstance(change['adr'], str)
        or not _ADR.fullmatch(change['adr'])
    ):
        raise ValueError('Baseline change metadata needs the accepted digest and a repository ADR path')
    return value


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(
        ['git', *arguments], cwd=root, check=True, capture_output=True, text=True, timeout=10
    ).stdout


def review_baseline(root: Path, candidate: Mapping[str, Any], base_ref: str | None) -> tuple[str, list[str]]:
    """Require a changed, exact-baseline-bound ADR for a proposed decrease, never claim reviewer approval.

    The caller's CI base SHA is supplied separately from repository baseline content. Local runs may omit
    it; the result then states that baseline-edit review was not checked.
    """
    if not base_ref:
        return 'not_checked_local_or_tag_run', []
    if not _SHA.fullmatch(base_ref) or base_ref == '0' * 40:
        raise ValueError('Baseline review needs a nonzero full base commit SHA')
    _git(root, 'cat-file', '-e', f'{base_ref}^{{commit}}')
    if not _git(root, 'ls-tree', '--name-only', base_ref, '--', BASELINE_PATH).strip():
        return 'initial_baseline_requires_pr_review', []
    previous_text = _git(root, 'show', f'{base_ref}:{BASELINE_PATH}')
    previous = load_baseline(previous_text)
    changes = compare(candidate['snapshot'], previous['snapshot'], tolerance=Fraction(0))
    if not changes:
        return 'unchanged_or_non_decreasing', []
    note = candidate['change']
    if note is None:
        return 'review_note_missing', [
            'Baseline decreased or changed population without an ADR note',
            *changes,
        ]
    old_hash = hashlib.sha256(previous_text.encode()).hexdigest()
    if note['previous_sha256'] != old_hash:
        return 'review_note_wrong_baseline', ['Baseline ADR note does not name the accepted baseline digest']
    adr = root / note['adr']
    if adr.is_symlink() or not adr.resolve().is_relative_to(root.resolve()) or not adr.is_file():
        return 'review_note_missing_file', ['Baseline ADR note must be a regular repository file']
    if note['adr'] not in _git(root, 'diff', '--name-only', base_ref, '--', note['adr']).splitlines():
        return 'review_note_unchanged', ['A baseline decrease needs a new or changed ADR note in this change']
    text = adr.read_text(encoding='utf-8')
    if old_hash not in text or digest(candidate['snapshot']) not in text:
        return 'review_note_unbound', [
            'ADR note must name the accepted baseline and proposed snapshot digests'
        ]
    return 'bound_adr_note_present_human_review_required', []
