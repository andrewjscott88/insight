"""Shard the existing mutation inventory and enforce one complete, global score.

Every worker keeps the same mutmut configuration and generates the whole inventory. Only the module
selectors passed to ``mutmut run`` differ. The score job checks that all inventories agree, then takes
each module's results from its assigned worker. Missing or unfinished work can never improve the score.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPLETED = frozenset({'killed', 'survived', 'no tests', 'timeout'})
MUTANT = re.compile(r'[\w.]+__mutmut_\d+')


def assignments(root: Path, shards: int) -> dict[str, int]:
    """Balance whole modules by source size without removing any configured source file."""
    if not 1 <= shards <= 64:
        raise ValueError('shards must be between 1 and 64')
    settings = tomllib.loads((root / 'pyproject.toml').read_text(encoding='utf-8'))
    paths: set[Path] = set()
    for configured in settings['tool']['mutmut']['source_paths']:
        path = root / configured
        if not path.exists():
            raise ValueError(f'mutation source does not exist: {configured}')
        paths.update(path.rglob('*.py') if path.is_dir() else [path])
    if len(paths) < shards:
        raise ValueError('there must be at least one source module per shard')
    sizes = [0] * shards
    result = {}
    for path in sorted(paths, key=lambda p: (-p.stat().st_size, p.as_posix())):
        module = '.'.join(path.relative_to(root / 'src').with_suffix('').parts)
        if path.suffix != '.py' or not all(part.isidentifier() for part in module.split('.')):
            raise ValueError(f'unsupported mutation source: {path}')
        shard = min(range(shards), key=lambda index: (sizes[index], index))
        result[module] = shard
        sizes[shard] += path.stat().st_size
    return result


def run_shard(root: Path, shard: int, shards: int) -> int:
    if not 0 <= shard < shards:
        raise ValueError('shard index is outside the configured range')
    selectors = [
        f'{module}.*' for module, owner in sorted(assignments(root, shards).items()) if owner == shard
    ]
    print(f'Mutation shard {shard + 1}/{shards}: {", ".join(selectors)}', flush=True)
    return subprocess.run(
        ['mutmut', 'run', '--max-children', '4', *selectors], cwd=root, check=False
    ).returncode


def read_results(path: Path) -> dict[str, str]:
    results = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        if not line.strip():
            continue
        name, separator, status = line.strip().rpartition(': ')
        if not separator or not MUTANT.fullmatch(name) or not status:
            raise ValueError(f'malformed mutation result in {path.name}')
        if name in results:
            raise ValueError(f'duplicate mutant in {path.name}: {name}')
        results[name] = status
    if not results:
        raise ValueError(f'empty mutation inventory in {path.name}')
    return results


def combined_results(root: Path, directory: Path, shards: int) -> dict[str, str]:
    owners = assignments(root, shards)
    combined: dict[str, str] = {}
    inventory: set[str] | None = None
    for shard in range(shards):
        results = read_results(directory / f'mutation-results-{shard}' / 'mutmut-results.txt')
        if inventory is None:
            inventory = set(results)
        elif inventory != set(results):
            raise ValueError(f'mutation inventory differs in shard {shard}')
        for name, status in results.items():
            module = name.rsplit('.', 1)[0]
            if module not in owners:
                raise ValueError(f'mutant outside the configured sources: {name}')
            if owners[module] == shard:
                combined[name] = status
    if set(combined) != inventory:
        raise ValueError('mutation shards did not cover the whole inventory')
    return combined


def score_results(results: dict[str, str], minimum: float) -> tuple[bool, str]:
    if not 0 < minimum <= 1:
        raise ValueError('minimum must be greater than zero and at most one')
    counts = Counter(results.values())
    score = counts['killed'] / len(results) if results else 0.0
    complete = bool(results) and set(counts) <= COMPLETED
    summary = (
        f'## Mutation testing\n\nScore **{score:.1%}** (minimum {minimum:.0%}), '
        f'from **{len(results):,}** mutants.\n\n'
        + '\n'.join(f'- {status}: {count}' for status, count in sorted(counts.items()))
        + '\n'
    )
    if not complete:
        summary += '\n**Incomplete or unrecognised results: the mutation gate fails.**\n'
    return complete and score >= minimum, summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shards', type=int, required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    run = commands.add_parser('run')
    run.add_argument('--shard', type=int, required=True)
    score = commands.add_parser('score')
    score.add_argument('--results', type=Path, required=True)
    score.add_argument('--minimum', type=float, default=float(os.environ.get('MUTATION_SCORE_MIN', '0.86')))
    args = parser.parse_args()
    try:
        if args.command == 'run':
            return run_shard(ROOT, args.shard, args.shards)
        passed, summary = score_results(combined_results(ROOT, args.results, args.shards), args.minimum)
        print(summary)
        if summary_path := os.environ.get('GITHUB_STEP_SUMMARY'):
            with Path(summary_path).open('a', encoding='utf-8') as output:
                output.write(summary)
        return 0 if passed else 1
    except (OSError, ValueError) as exc:
        print(f'Mutation gate failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
