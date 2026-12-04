"""Local calendar boundaries for digest publication, without database or scheduler state."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

Cadence = Literal['daily', 'weekly']


def digest_cadence(value: str) -> Cadence:
    if value not in ('daily', 'weekly'):
        raise ValueError('Choose a daily or weekly digest.')
    return 'daily' if value == 'daily' else 'weekly'


def aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError('Digest times must include a time zone.')
    return value.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class DigestCalendar:
    cadence: str
    timezone: str = 'UTC'
    local_time: str = '00:00'
    weekday: int = 0
    refresh_minutes: int = 0

    def __post_init__(self) -> None:
        digest_cadence(self.cadence)
        if self.refresh_minutes not in (0, 120):
            raise ValueError('Choose the calendar schedule or a two-hour refresh.')
        if self.refresh_minutes and (self.timezone != 'UTC' or self.local_time != '00:00'):
            raise ValueError('Use UTC and 00:00 for a two-hour refresh.')
        if not 0 <= self.weekday <= 6:
            raise ValueError('Choose a weekday from 0 (Monday) to 6 (Sunday).')
        if not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', self.local_time):
            raise ValueError('Use a local time in HH:MM format.')
        if len(self.timezone) > 80:
            raise ValueError('Choose a valid IANA time zone.')
        try:
            ZoneInfo(self.timezone)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError('Choose a valid IANA time zone.') from exc

    @property
    def days(self) -> int:
        return 1 if self.cadence == 'daily' else 7

    def _slot(self, day: date) -> datetime:
        # First occurrence for a repeated wall time. An absent wall time moves forward by the DST gap.
        local = datetime.combine(day, time.fromisoformat(self.local_time), ZoneInfo(self.timezone))
        return local.astimezone(UTC)

    def window(self, at: datetime) -> tuple[datetime, datetime]:
        """The latest completed calendar window, including a cutoff exactly equal to ``at``."""
        moment = aware_utc(at)
        if self.refresh_minutes:
            end = moment.replace(hour=moment.hour - moment.hour % 2, minute=0, second=0, microsecond=0)
            return end - timedelta(days=self.days), end
        day = moment.astimezone(ZoneInfo(self.timezone)).date()
        if self.cadence == 'weekly':
            day -= timedelta(days=(day.weekday() - self.weekday) % 7)
        if self._slot(day) > moment:
            day -= timedelta(days=self.days)
        end = self._slot(day)
        previous = day - timedelta(days=self.days)
        while self._slot(previous) >= end:  # Historical zones may have skipped an entire calendar date.
            previous -= timedelta(days=self.days)
        return self._slot(previous), end

    def next_slot(self, at: datetime) -> datetime:
        """The first calendar cutoff strictly after ``at``; never enqueue a catch-up flood."""
        _, end = self.window(at)
        if self.refresh_minutes:
            return end + timedelta(minutes=self.refresh_minutes)
        day = end.astimezone(ZoneInfo(self.timezone)).date() + timedelta(days=self.days)
        while self._slot(day) <= aware_utc(at):
            day += timedelta(days=self.days)
        return self._slot(day)
