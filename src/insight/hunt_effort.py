"""Authored hunt effort estimates and pure display selection; no report-based inference."""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import ConfigDict, Field, StrictInt, field_validator
from pydantic.dataclasses import dataclass

if TYPE_CHECKING:
    from .hunt_guide_hunts import PlannedHunt

Difficulty = Literal['foundation', 'intermediate', 'advanced']
DifficultyFilter = Literal['all', 'foundation', 'intermediate', 'advanced']
EffortOrder = Literal['guide', 'difficulty', 'time']
_Label = Annotated[str, Field(strict=True, min_length=1, max_length=80)]
_Labels = Annotated[tuple[_Label, ...], Field(min_length=1, max_length=8)]
_LEVELS = ('foundation', 'intermediate', 'advanced')
ESTIMATE_NOTICE = 'Time estimates assume the logs are ready. Setup and further review can take longer.'


@dataclass(frozen=True, slots=True, config=ConfigDict(extra='forbid'))
class HuntEffort:
    """A template author's estimate for one scoped review, not a measured completion time."""

    difficulty: Difficulty
    min_minutes: Annotated[StrictInt, Field(ge=5, le=480)]
    max_minutes: Annotated[StrictInt, Field(ge=5, le=480)]
    skills: _Labels
    roles: _Labels

    @field_validator('skills', 'roles')
    @classmethod
    def _plain_unique_labels(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(value != value.strip() or not value.isprintable() for value in values):
            raise ValueError('Effort labels must be printable text without edge whitespace')
        if len({value.casefold() for value in values}) != len(values):
            raise ValueError('Effort labels must be unique')
        return values

    def __post_init__(self) -> None:
        if self.min_minutes > self.max_minutes:
            raise ValueError('The minimum time must not exceed the maximum time')


def time_label(effort: HuntEffort) -> str:
    """Render stored minute bounds without rounding them or inferring work from evidence."""
    if effort.min_minutes == effort.max_minutes:
        return f'{effort.min_minutes} min'
    return f'{effort.min_minutes}–{effort.max_minutes} min'


def effort_lines(effort: HuntEffort | None) -> tuple[str, ...]:
    """One shared plain-text projection for cards, Markdown, PDF and narrative accounting."""
    if effort is None:
        return ()
    return (
        f'Level: {effort.difficulty.capitalize()}. Time estimate: {time_label(effort)}.',
        'Useful skills: ' + '; '.join(effort.skills) + '.',
        'Suggested roles: ' + '; '.join(effort.roles) + '.',
        ESTIMATE_NOTICE,
    )


def _check_minutes(value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 5 <= value <= 480:
        raise ValueError('Time available must be a whole number of minutes from 5 to 480')


def select_hunts(
    hunts: tuple[PlannedHunt, ...],
    *,
    difficulty: DifficultyFilter = 'all',
    available_minutes: int | None = None,
    order: EffortOrder = 'guide',
) -> tuple[PlannedHunt, ...]:
    """Select an on-screen view; preserve the canonical guide and stable order within ties.

    A time filter uses the estimate's upper bound. Unrated outlines match only the unrestricted
    view, and sort after rated hunts. Neither estimates nor these controls establish local readiness.
    """
    if difficulty not in ('all', *_LEVELS) or order not in ('guide', 'difficulty', 'time'):
        raise ValueError('Choose a known hunt level and order')
    if available_minutes is not None:
        _check_minutes(available_minutes)
    selected = tuple(
        hunt
        for hunt in hunts
        if (difficulty == 'all' or (hunt.effort is not None and hunt.effort.difficulty == difficulty))
        and (
            available_minutes is None
            or (hunt.effort is not None and hunt.effort.max_minutes <= available_minutes)
        )
    )
    if order == 'difficulty':
        return tuple(
            sorted(selected, key=lambda hunt: _LEVELS.index(hunt.effort.difficulty) if hunt.effort else 3)
        )
    if order == 'time':
        return tuple(
            sorted(
                selected,
                key=lambda hunt: (
                    (hunt.effort.max_minutes, hunt.effort.min_minutes) if hunt.effort else (481, 481)
                ),
            )
        )
    return selected
