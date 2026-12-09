"""Log bounded finding metadata from local CodeQL SARIF without evidence or values."""

from __future__ import annotations

import argparse
import json
import math
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import TypedDict, cast
from urllib.parse import unquote, urlsplit


class Finding(TypedDict):
    rule: str | None
    severity: str | None
    path: str | None
    line: int | None


def _object(value: object) -> dict[str, object]:
    return cast(dict[str, object], value) if isinstance(value, dict) else {}


def _array(value: object) -> list[object]:
    return cast(list[object], value) if isinstance(value, list) else []


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and len(value) <= 512 else None


def _severity(rule: dict[str, object], result: dict[str, object]) -> str | None:
    raw = _object(rule.get('properties')).get('security-severity')
    if isinstance(raw, (str, int, float)) and not isinstance(raw, bool):
        try:
            score = float(raw)
        except ValueError:
            score = math.nan
        if math.isfinite(score) and 0 < score <= 10:
            return 'critical' if score >= 9 else 'high' if score >= 7 else 'medium' if score >= 4 else 'low'
    level = result.get('level', _object(rule.get('defaultConfiguration')).get('level'))
    return level if isinstance(level, str) and level in {'error', 'warning', 'note', 'none'} else None


def _path(uri: object, root: Path) -> str | None:
    if not isinstance(uri, str) or len(uri) > 4096:
        return None
    try:
        parts = urlsplit(uri)
        if parts.scheme not in {'', 'file'} or parts.netloc or parts.query or parts.fragment:
            return None
        decoded = unquote(parts.path, errors='strict')
        if any(char in decoded for char in '\x00\r\n'):
            return None
        return (root / decoded).resolve().relative_to(root).as_posix()
    except (OSError, UnicodeError, ValueError):
        return None


def findings(report: object, repository: Path) -> Iterator[Finding]:
    """Project only rule, severity and primary repository location, never SARIF evidence."""
    root = repository.resolve()
    for item in _array(_object(report).get('runs')):
        run = _object(item)
        driver = _object(_object(run.get('tool')).get('driver'))
        rules = [_object(rule) for rule in _array(driver.get('rules'))]
        by_id = {rule_id: rule for rule in rules if (rule_id := _text(rule.get('id'))) is not None}
        for entry in _array(run.get('results')):
            result = _object(entry)
            rule_id = _text(result.get('ruleId'))
            rule = by_id.get(rule_id, {}) if rule_id is not None else {}
            index = result.get('ruleIndex')
            if (
                not rule
                and isinstance(index, int)
                and not isinstance(index, bool)
                and 0 <= index < len(rules)
            ):
                rule = rules[index]
                rule_id = rule_id or _text(rule.get('id'))
            locations = _array(result.get('locations')) or [None]
            for location in locations:
                physical = _object(_object(location).get('physicalLocation'))
                path = _path(_object(physical.get('artifactLocation')).get('uri'), root)
                line = _object(physical.get('region')).get('startLine')
                yield {
                    'rule': rule_id,
                    'severity': _severity(rule, result),
                    'path': path,
                    'line': line
                    if isinstance(line, int) and not isinstance(line, bool) and line > 0
                    else None,
                }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sarif_directory', type=Path)
    parser.add_argument('--repository-root', type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    if not args.sarif_directory.is_dir():
        return 1
    try:
        for path in sorted(args.sarif_directory.glob('*.sarif')):
            report: object = json.loads(path.read_text(encoding='utf-8'))
            for finding in findings(report, args.repository_root):
                # One JSON line cannot inject a workflow command, even if a metadata field contains a newline.
                print(json.dumps(finding, ensure_ascii=True, sort_keys=True))
    except (OSError, UnicodeError, json.JSONDecodeError):
        # Do not echo malformed report content, file names or exception details into public CI logs.
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
