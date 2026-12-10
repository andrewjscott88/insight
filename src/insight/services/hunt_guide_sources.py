"""Visible catalog source associations and explicit, audited links to already imported reports."""

from __future__ import annotations

from dataclasses import replace

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..hunt_guide import GuideCatalogSource
from ..hunt_guide_sources import catalog_sources
from ..models import ActorDocument, Document, SoftwareDocument
from ..schemas import ActorLinkInput, SoftwareLinkInput, most_restrictive
from ..threat_library import library
from .actors import link_report, resolve_group
from .audit import audit
from .software import link_software_report
from .tlp import _visible, visible_levels


def _source_specs(
    db: Session, kind: str, ref: str, max_tlp: str | None
) -> tuple[str, tuple[GuideCatalogSource, ...], int]:
    catalog = library()
    if kind == 'actor':
        subject = resolve_group(db, ref, max_tlp=max_tlp)
        if subject.catalog is None:
            return subject.ref, (), 0
        sources, omitted = catalog_sources(catalog, kind, subject.catalog.id)
        return subject.ref, sources, omitted
    if kind == 'software':
        ref = ref.strip().upper()
        if ref not in catalog.software:
            raise LookupError('Catalog source unavailable')
        sources, omitted = catalog_sources(catalog, kind, ref)
        return ref, sources, omitted
    return ref, (), 0


def _catalog_sources(
    db: Session, kind: str, ref: str, *, max_tlp: str | None
) -> tuple[tuple[GuideCatalogSource, ...], str, int]:
    """Link state uses current, visible documents AND links, including reports beyond the guide cap."""
    ref, sources, omitted = _source_specs(db, kind, ref, max_tlp)
    if not sources:
        return (), 'CLEAR', omitted
    link = ActorDocument if kind == 'actor' else SoftwareDocument
    subject = ActorDocument.group_ref if kind == 'actor' else SoftwareDocument.software_id
    rows = db.execute(
        select(Document.source_url, Document.tlp, link.tlp)
        .join(link, link.document_id == Document.id)
        .where(
            subject == ref,
            Document.source_url.in_([source.url for source in sources]),
            Document.is_current.is_(True),
            link.tlp.in_(visible_levels(max_tlp)),
            *_visible(max_tlp),
        )
        .distinct()
    ).all()
    linked = {url for url, _, _ in rows}
    label = most_restrictive(
        'CLEAR', *(value for _, doc_tlp, link_tlp in rows for value in (doc_tlp, link_tlp))
    )
    return tuple(replace(source, linked=source.url in linked) for source in sources), label, omitted


def _current_source(
    db: Session, kind: str, ref: str, source_id: str, url: str, max_tlp: str | None
) -> tuple[str, GuideCatalogSource]:
    ref, sources, _ = _source_specs(db, kind, ref, max_tlp)
    source = next((item for item in sources if item.source_id == source_id and item.url == url), None)
    if source is None:
        raise LookupError('Catalog source unavailable')
    return ref, source


def hunt_guide_source_choices(
    db: Session, kind: str, ref: str, source_id: str, url: str, *, max_tlp: str | None = None
) -> list[tuple[str, str, str]]:
    """Up to 50 current visible reports with this exact catalog URL; no report body or link notes."""
    _, source = _current_source(db, kind, ref, source_id, url, max_tlp)
    rows = db.execute(
        select(Document.id, Document.title, Document.tlp)
        .where(Document.source_url == source.url, Document.is_current.is_(True), *_visible(max_tlp))
        .order_by(Document.created_at.desc(), Document.id)
        .limit(50)
    )
    return [(document_id, title, tlp) for document_id, title, tlp in rows]


def link_hunt_guide_source(
    db: Session,
    kind: str,
    ref: str,
    source_id: str,
    url: str,
    document_id: str,
    *,
    max_tlp: str | None = None,
) -> None:
    """Link an exact current catalog reference to an existing report; preserve notes and sharing labels.

    The workspace must hold HUNTING. No source is fetched, imported or automatically attributed here.
    The report is locked before the existing audited link service locks/upserts the association.
    """
    ref, source = _current_source(db, kind, ref, source_id, url, max_tlp)
    doc = db.scalar(
        select(Document)
        .where(
            Document.id == document_id,
            Document.source_url == source.url,
            Document.is_current.is_(True),
            *_visible(max_tlp),
        )
        .with_for_update()
    )
    if doc is None:
        raise LookupError('Catalog source unavailable')
    if kind == 'actor':
        link_report(db, ref, ActorLinkInput(document_id=doc.id), max_tlp=max_tlp, preserve_note=True)
    else:
        link_software_report(
            db, ref, SoftwareLinkInput(document_id=doc.id), max_tlp=max_tlp, preserve_note=True
        )
    audit(db, 'hunt.source.link', ref, f'{source.source_id}; report:{doc.id}')
