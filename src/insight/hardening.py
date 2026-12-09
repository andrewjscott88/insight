"""Plain-language guidance for each start-up hardening gap (ADR 0055). No deployment values."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from .config import Settings

RUNBOOK: Final = 'https://github.com/andrewjscott88/insight/blob/main/docs/RUNBOOK.md'
_FIXES: Final = {
    'INSIGHT_SECURE_COOKIES': ('Set up secure cookies', '#reverse-proxy-public-deployment'),
    'INSIGHT_MFA': ('Pair an authenticator app', '#sign-in-second-factor-mfa'),
    'INSIGHT_DEV_NO_AUTH': ('Turn off open access', '#temporary-password-free-access'),
}


@dataclass(frozen=True, slots=True)
class HardeningGap:
    """One explanation and a fixed, trusted documentation link; never a user-supplied URL."""

    message: str
    action: str
    href: str


def hardening_checks(settings: Settings) -> tuple[HardeningGap, ...]:
    """Show every current gap, even if a future gap has no dedicated help section yet."""
    checks = []
    for gap in settings.hardening_gaps():
        name = gap.split(' ', 1)[0]
        action, anchor = _FIXES.get(
            name, ('Review the start-up settings', '#secure-defaults-and-start-up-check')
        )
        checks.append(HardeningGap(gap, action, RUNBOOK + anchor))
    return tuple(checks)
