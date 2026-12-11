"""Current-access coverage of hunt guide content; no saved snapshot or assessment is written."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from ..hunt_guide_coverage import CoveragePage, coverage_page, guide_coverage
from .hunt_guides import hunt_guide


def hunt_guide_coverage(
    db: Session,
    kind: str,
    ref: str,
    *,
    max_tlp: str | None = None,
    now: datetime | None = None,
    offset: int = 0,
    limit: int = 50,
) -> CoveragePage:
    """Rebuild under current visibility before computing counts or returning any page."""
    guide = hunt_guide(db, kind, ref, max_tlp=max_tlp, now=now)
    return coverage_page(guide_coverage(guide), offset=offset, limit=limit)
