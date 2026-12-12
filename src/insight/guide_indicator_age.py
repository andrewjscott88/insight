"""Daily report-age guidance for accepted guide indicators; no activity or confidence claim."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from typing import Literal


@dataclass(frozen=True, slots=True)
class ReportAge:
    report_id: str
    added_at: str
    half_life_days: int | None


@dataclass(frozen=True, slots=True)
class IndicatorAge:
    age_as_of: str
    age_days: int | None
    half_life_days: int | None
    age_weight: float
    age_report_id: str
    stale: bool
    recommended_use: Literal['review_before_use', 'retro_hunt_only']
    date_basis: Literal['report_added'] = 'report_added'
    observed_first_seen: None = None
    observed_last_seen: None = None


def _report_day(value: str) -> date | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC).date() if parsed.tzinfo is None else parsed.astimezone(UTC).date()


def indicator_age(reports: tuple[ReportAge, ...], now: datetime) -> IndicatorAge:
    """Use the strongest visible report's decay, with stable ties and one UTC-day evaluation clock.

    This is only the ageing factor from ADR 0033. It is not the combined confidence score. A report
    added recently does not establish recent activity. Invalid dates fail to retro-hunt-only guidance.
    """
    today = now.replace(tzinfo=UTC).date() if now.tzinfo is None else now.astimezone(UTC).date()
    ranked = []
    for report in reports:
        added = _report_day(report.added_at)
        days = max(0, (today - added).days) if added is not None else None
        period = report.half_life_days
        if period is not None and (type(period) is not int or not 1 <= period <= 3_650):
            raise ValueError('A report half-life must be 1 to 3650 days or absent')
        weight = 0.0 if days is None else (0.5 ** (days / period) if period else 1.0)
        ranked.append((weight, report.report_id, days, period))
    if not ranked:
        return IndicatorAge(today.isoformat(), None, None, 0.0, '', True, 'retro_hunt_only')
    weight, report_id, days, period = min(
        ranked, key=lambda row: (-row[0], row[2] if row[2] is not None else float('inf'), row[1])
    )
    stale = days is None or (period is not None and days >= period)
    return IndicatorAge(
        today.isoformat(),
        days,
        period,
        round(weight, 6),
        report_id,
        stale,
        'retro_hunt_only' if stale else 'review_before_use',
    )


def age_fields(value: IndicatorAge | None) -> dict[str, str | int | float | bool | None]:
    """Additive sweep fields also have explicit unknown defaults for old in-memory entries."""
    if value is not None:
        return asdict(value)
    return {
        'age_as_of': None,
        'age_days': None,
        'half_life_days': None,
        'age_weight': None,
        'age_report_id': None,
        'stale': None,
        'recommended_use': None,
        'date_basis': 'report_added',
        'observed_first_seen': None,
        'observed_last_seen': None,
    }


def age_guidance(value: IndicatorAge | None) -> str:
    """Fixed, plain text shared by guide cards and exports. Source prose is never included."""
    if value is None:
        return 'Activity window: unknown. Age weight: not assessed. Review before use.'
    period = f'{value.half_life_days} days' if value.half_life_days else 'none; this kind does not age'
    age = 'unknown' if value.age_days is None else f'{value.age_days} days'
    source = value.age_report_id or 'unknown'
    use = 'Retro-hunt only; check past logs.' if value.stale else 'Review before use.'
    return (
        f'Activity window: unknown. Age weight: {value.age_weight:.6f}; half-life: {period}. '
        f'Report age: {age}. Age source report: {source}. '
        f'Age checked: {value.age_as_of} (UTC). {use}'
    )
