"""Embed an explicitly supplied source revision in an Insight wheel or image before packaging."""

from __future__ import annotations

import argparse
import re
from pathlib import Path


def stamp(path: Path, commit: str) -> None:
    if commit != 'unknown' and re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', commit) is None:
        raise ValueError('Build revision must be a full lowercase Git commit ID or unknown')
    path.write_text(
        '"""Source revision stamped by the package build; not an authenticity signature."""\n\n'
        'from typing import Final\n\n'
        f'BUILD_COMMIT: Final = {commit!r}\n',
        encoding='utf-8',
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--output', type=Path, default=Path('src/insight/build_info.py'))
    args = parser.parse_args()
    try:
        stamp(args.output, args.commit)
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
