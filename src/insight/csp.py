"""Browser policy and bounded, non-sensitive violation summaries (ADR 0054)."""

from __future__ import annotations

from typing import Final, Literal

CspMode = Literal['report', 'enforce']
CSP_REPORT_PATH: Final = '/csp-report'
CSP_REPORT_BYTES: Final = 8192
CSP_REPORT_BATCH: Final = 8


def parse_csp(value: str) -> CspMode:
    """A typo must not silently disable the browser policy. This release defaults to report mode."""
    choice = value.strip().lower() or 'report'
    if choice == 'report':
        return 'report'
    if choice == 'enforce':
        return 'enforce'
    raise RuntimeError(f'INSIGHT_CSP must be "report" or "enforce"; got {value!r}')


def browser_policy(nonce: str) -> str:
    """Only trusted template literals receive the per-response nonce; report content never does."""
    return '; '.join(
        (
            "default-src 'self'",
            f"script-src 'nonce-{nonce}' 'strict-dynamic'",
            "script-src-attr 'none'",
            f"style-src 'self' 'nonce-{nonce}'",
            "style-src-attr 'none'",
            "img-src 'self' data:",
            "font-src 'self'",
            "connect-src 'self'",
            "frame-src 'none'",
            "frame-ancestors 'none'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'self'",
            "worker-src 'none'",
            f'report-uri {CSP_REPORT_PATH}',
            'report-to insight-csp',
        )
    )
