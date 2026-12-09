"""Fail the ZAP milestone gate on any CSP, Permissions-Policy, COOP or CORP alert, at any risk level."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

_RULES = frozenset({'10038', '10055', '10063'})
_REFERENCES = frozenset({'90004-1', '90004-3', '200005-15', '200005-23'})
_NAMES = re.compile(
    r'\bCSP\b|Content[ -]Security[ -]Policy|Permissions?[ -]Policy|'
    r'Cross-Origin-(?:Opener|Resource)-Policy|\bCOOP\b|\bCORP\b',
    re.IGNORECASE,
)


def problems(report: Any) -> list[str]:
    """A missing/malformed report is a failed gate, never evidence of zero findings."""
    if not isinstance(report, dict) or not isinstance(report.get('site'), list) or not report['site']:
        return ['ZAP report has no scanned sites']
    found = []
    for site in report['site']:
        if not isinstance(site, dict) or not isinstance(site.get('alerts'), list):
            found.append('ZAP report has no alert list for a scanned site')
            continue
        for alert in site['alerts']:
            if not isinstance(alert, dict):
                found.append('ZAP report contains a malformed alert')
                continue
            name = str(alert.get('name', alert.get('alert', '')))
            rule = str(alert.get('pluginid', ''))
            reference = str(alert.get('alertRef', ''))
            if rule in _RULES or reference in _REFERENCES or _NAMES.search(name):
                found.append(f'{reference or rule}: {name or "Browser-header alert"}')
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports', type=Path, nargs='+')
    args = parser.parse_args()
    errors: list[str] = []
    for path in args.reports:
        try:
            errors.extend(f'{path.name}: {message}' for message in problems(json.loads(path.read_text())))
        except (OSError, ValueError) as error:
            errors.append(f'{path.name}: cannot read ZAP report ({type(error).__name__})')
    print('\n'.join(errors) if errors else 'ZAP: no CSP, Permissions-Policy, COOP or CORP alerts')
    return int(bool(errors))


if __name__ == '__main__':
    raise SystemExit(main())
