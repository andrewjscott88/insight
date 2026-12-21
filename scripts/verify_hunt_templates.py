"""Verify hunt template tiers and record promotions or demotions (R21, ADR 0087).

    python scripts/verify_hunt_templates.py                      # report evidence and tiers as JSON
    python scripts/verify_hunt_templates.py --check [--base F]   # CI: log valid, append-only, tiers current
    python scripts/verify_hunt_templates.py --sync               # append automated silver/bronze events
    python scripts/verify_hunt_templates.py --review ID --reviewer LOGIN --reason TEXT   # gold, by a person

Automation never grants gold. ``--sync`` promotes to silver, re-verifies silver on changed evidence, and
demotes when evidence no longer supports a tier. Every change is a new line in the event log; nothing is
rewritten.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from insight.hunt_events import (
    GENESIS,
    VERIFIER,
    HuntEvent,
    check_append_only,
    effective_tier,
    line,
    parse_log,
)
from insight.hunt_template_catalog import catalog
from insight.hunt_verify import TIERS, Tier, current_evidence, eligible, evidence_sha256

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / 'src' / 'insight' / 'hunt_templates'
LOG = TEMPLATES / 'hunt_events.jsonl'


def _recorded(log: tuple[HuntEvent, ...], template_id: str) -> HuntEvent | None:
    return next((event for event in reversed(log) if event.template_id == template_id), None)


def report(log: tuple[HuntEvent, ...]) -> list[dict[str, Any]]:
    rows = []
    for record in catalog():
        document = current_evidence()[record.id]
        event = _recorded(log, record.id)
        rows.append({
            'template_id': record.id,
            'metadata_tier': record.tier,
            'recorded_tier': event.to_tier if event else 'bronze',
            'effective_tier': effective_tier(record.id, log),
            'eligible_tier': eligible(document),
            'evidence_sha256': evidence_sha256(document),
            'query_problems': {q['language']: q['problems'] for q in document['queries'] if q['problems']},
            'fixture_mismatches': [
                c['id'] for c in document['fixture_cases'] if c['expected'] != c['observed']
            ],
        })  # fmt: skip
    return rows


def problems(log: tuple[HuntEvent, ...]) -> list[str]:
    found = []
    for row in report(log):
        name = row['template_id']
        if row['metadata_tier'] != row['recorded_tier']:
            found.append(
                f'{name}: metadata tier {row["metadata_tier"]} differs from the log ({row["recorded_tier"]})'
            )
        if row['recorded_tier'] != row['effective_tier']:
            found.append(f'{name}: {row["recorded_tier"]} is not supported by current evidence; run --sync')
        elif row['recorded_tier'] == 'bronze' and row['eligible_tier'] != 'bronze':
            found.append(f'{name}: eligible for silver but still bronze; run --sync')
    return found


def _append(log: list[HuntEvent], content: bytearray, **fields: Any) -> None:
    previous = hashlib.sha256(line(log[-1])).hexdigest() if log else GENESIS
    event = HuntEvent(
        format='insight-hunt-event-1', sequence=len(log) + 1, previous_sha256=previous, **fields
    )
    log.append(event)
    content.extend(line(event))


def _change(source: Tier, target: Tier) -> str:
    step = TIERS.index(target) - TIERS.index(source)
    return 'promote' if step > 0 else 'demote' if step < 0 else 'reverify'


def sync(log: tuple[HuntEvent, ...], content: bytes, today: str) -> tuple[bytes, dict[str, Tier]]:
    events, output = list(log), bytearray(content)
    tiers: dict[str, Tier] = {}
    for record in catalog():
        document = current_evidence()[record.id]
        digest, event = evidence_sha256(document), _recorded(log, record.id)
        recorded: Tier = event.to_tier if event else 'bronze'
        if recorded == 'gold' and event and event.evidence_sha256 == digest and eligible(document) == 'gold':
            tiers[record.id] = 'gold'
            continue
        target: Tier = 'bronze' if eligible(document) == 'bronze' else 'silver'
        current = event is not None and event.evidence_sha256 == digest
        if (recorded == target and current) or recorded == target == 'bronze':
            tiers[record.id] = target
            continue
        first = next((p for q in document['queries'] for p in q['problems']), '')
        reason = (
            f'Automated: {len(document["queries"])} printed queries pass syntax and schema-profile '
            'field checks.'
            if target == 'silver'
            else f'Automated: verification no longer supports {recorded}. First problem: {first}'[:1_200]
        )
        _append(
            events, output, template_id=record.id, change=_change(recorded, target), from_tier=recorded,
            to_tier=target, actor_type='automated', actor=VERIFIER, reason=reason, evidence_sha256=digest,
            recorded=today,
        )  # fmt: skip
        tiers[record.id] = target
    return bytes(output), tiers


def review(
    log: tuple[HuntEvent, ...], content: bytes, template_id: str, reviewer: str, reason: str, today: str
) -> bytes:
    document = current_evidence()[template_id]
    if effective_tier(template_id, log) != 'silver' or eligible(document) != 'gold':
        raise SystemExit(f'{template_id} must be effective silver with passing fixtures before a gold review')
    events, output = list(log), bytearray(content)
    _append(
        events, output, template_id=template_id, change='promote', from_tier='silver', to_tier='gold',
        actor_type='reviewer', actor=reviewer, reason=reason, evidence_sha256=evidence_sha256(document),
        recorded=today,
    )  # fmt: skip
    return bytes(output)


def write_tiers(tiers: dict[str, Tier]) -> None:
    for record in catalog():
        if record.tier == tiers[record.id]:
            continue
        path = TEMPLATES / f'{record.id}.yml'
        text = path.read_text(encoding='utf-8')
        old, new = f'"tier": "{record.tier}"', f'"tier": "{tiers[record.id]}"'
        if text.count(old) != 1:
            raise SystemExit(f'{path.name}: cannot find exactly one tier field')
        path.write_text(text.replace(old, new), encoding='utf-8')


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--sync', action='store_true')
    mode.add_argument('--review', metavar='TEMPLATE_ID')
    parser.add_argument('--base', type=Path, help='base-branch copy of the log (append-only check)')
    parser.add_argument('--reviewer', help='GitHub login of the person promoting to gold')
    parser.add_argument('--reason', help='why the reviewer accepts the hunt as gold')
    parser.add_argument('--date', default=datetime.now(UTC).date().isoformat())
    args = parser.parse_args(argv)
    content = LOG.read_bytes() if LOG.is_file() else b''
    log = parse_log(content)
    if args.check:
        if args.base is not None:
            check_append_only(args.base.read_bytes() if args.base.is_file() else b'', content)
        found = problems(log)
        for message in found:
            print(message, file=sys.stderr)
        return 1 if found else 0
    if args.sync:
        content, tiers = sync(log, content, args.date)
        parse_log(content)
        LOG.write_bytes(content)
        write_tiers(tiers)
        print(json.dumps(tiers, sort_keys=True))
        return 0
    if args.review:
        if not args.reviewer or not args.reason:
            parser.error('--review needs --reviewer and --reason')
        content = review(log, content, args.review, args.reviewer, args.reason, args.date)
        parse_log(content)
        LOG.write_bytes(content)
        write_tiers({**{r.id: r.tier for r in catalog()}, args.review: 'gold'})
        return 0
    print(json.dumps(report(log), indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
