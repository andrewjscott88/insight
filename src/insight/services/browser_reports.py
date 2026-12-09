"""Untrusted browser reports: fixed audit summaries, never URLs, code or source content."""

from __future__ import annotations

import json
from typing import Final

from sqlalchemy.orm import Session

from ..schemas import CspViolationInput
from .audit import audit

_DIRECTIVES: Final = frozenset(
    {
        'default-src',
        'script-src',
        'script-src-elem',
        'script-src-attr',
        'style-src',
        'style-src-elem',
        'style-src-attr',
        'img-src',
        'font-src',
        'connect-src',
        'frame-src',
        'frame-ancestors',
        'object-src',
        'base-uri',
        'form-action',
        'worker-src',
        'media-src',
        'manifest-src',
    }
)
_BLOCKED: Final = frozenset({'inline', 'eval', 'wasm-eval', 'data', 'blob'})


def record_csp_report(db: Session, report: CspViolationInput) -> None:
    """Record an unverified diagnostic without accepting an audit action, actor or intelligence content."""
    directive = (report.effective or report.violated).partition(' ')[0]
    blocked = (report.blocked or '').partition(':')[0]
    detail = {
        'directive': directive if directive in _DIRECTIVES else 'other',
        'disposition': report.disposition,
        'blocked_type': blocked if blocked in _BLOCKED else 'url-or-other',
        'status': report.status,
        'verified': False,
    }
    audit(db, 'security.csp', 'browser-policy', json.dumps(detail, sort_keys=True))
