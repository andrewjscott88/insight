"""Collect exact tags only from the guide's already selected, visible report set."""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Document, DocumentTechnique
from .techniques import TAGGED
from .tlp import _visible


def _report_techniques(
    db: Session, report_ids: Iterable[str], *, max_tlp: str | None
) -> dict[str, tuple[str, ...]]:
    """Recheck report visibility/currentness; explicit subject-link visibility is the caller's job."""
    found: dict[str, list[str]] = {}
    rows = db.execute(
        select(DocumentTechnique.technique_id, DocumentTechnique.document_id)
        .join(Document, Document.id == DocumentTechnique.document_id)
        .where(
            Document.id.in_(tuple(report_ids)),
            Document.is_current.is_(True),
            DocumentTechnique.status == TAGGED,
            *_visible(max_tlp),
        )
        .order_by(DocumentTechnique.technique_id, DocumentTechnique.document_id)
    )
    for tid, ref in rows:
        found.setdefault(tid, []).append(ref)
    return {tid: tuple(refs) for tid, refs in found.items()}
