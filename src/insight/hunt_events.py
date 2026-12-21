"""Append-only, hash-chained tier events for packaged hunt templates (R21, ADR 0087).

``hunt_templates/hunt_events.jsonl`` holds one canonical JSON event per line. Each line names the previous
line's SHA-256, so an edit or deletion anywhere breaks the chain, and CI also requires the file to extend the
base branch's copy byte for byte. A template's tier is the ``to_tier`` of its latest event (bronze if none),
but it is **effective** only while that event's evidence hash equals the template's current evidence.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date
from functools import cache
from importlib.resources import files
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, StrictInt, StrictStr, model_validator

from .hunt_template_schema import Digest, Key, Text, _Record
from .hunt_verify import PRINTABLE, TIERS, Tier, current_evidence, eligible, evidence_sha256

LOG_RESOURCE = 'hunt_templates/hunt_events.jsonl'
GENESIS = '0' * 64
VERIFIER = 'insight-verifier'
MAX_LOG_BYTES = 1_000_000


def _iso_date(value: str) -> str:
    date.fromisoformat(value)
    return value


Reviewer = Annotated[StrictStr, Field(pattern=r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$')]


class HuntEvent(_Record):
    format: Literal['insight-hunt-event-1']
    sequence: Annotated[StrictInt, Field(ge=1)]
    template_id: Key
    change: Literal['promote', 'demote', 'reverify']
    from_tier: Tier
    to_tier: Tier
    actor_type: Literal['automated', 'reviewer']
    actor: Reviewer
    reason: Text
    evidence_sha256: Digest
    recorded: Annotated[StrictStr, Field(pattern=r'^[0-9]{4}-[0-9]{2}-[0-9]{2}$'), AfterValidator(_iso_date)]
    previous_sha256: Digest

    @model_validator(mode='after')
    def _typed_change(self) -> Self:
        step = TIERS.index(self.to_tier) - TIERS.index(self.from_tier)
        if {'promote': step > 0, 'demote': step < 0, 'reverify': step == 0}[self.change] is False:
            raise ValueError('Event change does not match its tier movement')
        if self.change == 'reverify' and self.to_tier == 'bronze':
            raise ValueError('Bronze is never verified')
        if (self.actor_type == 'automated') != (self.actor == VERIFIER):
            raise ValueError('Only the verifier acts automatically, and it is not a reviewer')
        if self.to_tier == 'gold' and self.actor_type != 'reviewer':
            raise ValueError('Gold needs a named reviewer')
        return self


def line(event: HuntEvent) -> bytes:
    return json.dumps(event.model_dump(), sort_keys=True, separators=(',', ':')).encode('ascii') + b'\n'


def parse_log(content: bytes) -> tuple[HuntEvent, ...]:
    """Validate the whole chain: canonical lines, sequence, hashes, tier continuity and date order."""
    if len(content) > MAX_LOG_BYTES:
        raise ValueError('Hunt event log exceeds its one-megabyte bound')
    if content and not content.endswith(b'\n'):
        raise ValueError('Hunt event log must end with a newline')
    events: list[HuntEvent] = []
    tiers: dict[str, str] = {}
    previous, last_date = GENESIS, ''
    for number, raw in enumerate(content.splitlines(keepends=True), start=1):
        event = HuntEvent.model_validate_json(raw)
        if line(event) != raw:
            raise ValueError(f'Hunt event {number} is not canonical')
        if event.sequence != number or event.previous_sha256 != previous:
            raise ValueError(f'Hunt event {number} breaks the sequence or hash chain')
        if event.from_tier != tiers.get(event.template_id, 'bronze'):
            raise ValueError(f'Hunt event {number} does not start from the current tier')
        if event.recorded < last_date:
            raise ValueError(f'Hunt event {number} is dated before the previous event')
        previous, last_date = hashlib.sha256(raw).hexdigest(), event.recorded
        tiers[event.template_id] = event.to_tier
        events.append(event)
    return tuple(events)


def check_append_only(base: bytes, current: bytes) -> None:
    if not current.startswith(base):
        raise ValueError('Hunt event log was edited or truncated; it may only be appended to')


@cache
def events() -> tuple[HuntEvent, ...]:
    with files('insight').joinpath(LOG_RESOURCE).open('rb') as stream:
        return parse_log(stream.read(MAX_LOG_BYTES + 1))


def latest(template_id: str, log: tuple[HuntEvent, ...] | None = None) -> HuntEvent | None:
    return next(
        (e for e in reversed(log if log is not None else events()) if e.template_id == template_id), None
    )


def effective_tier(template_id: str, log: tuple[HuntEvent, ...] | None = None) -> Tier:
    """The recorded tier if its evidence is still current and still supports it; otherwise bronze."""
    event = latest(template_id, log)
    document = current_evidence().get(template_id)
    if event is None or document is None or event.to_tier == 'bronze':
        return 'bronze'
    if event.evidence_sha256 != evidence_sha256(document):
        return 'bronze'
    if TIERS.index(event.to_tier) > TIERS.index(eligible(document)):
        return 'bronze'
    return event.to_tier


def printable(template_id: str) -> bool:
    return effective_tier(template_id) in PRINTABLE
