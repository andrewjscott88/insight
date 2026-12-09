"""MFA support for synthetic CI fixtures; never changes the application's replay rules."""

from __future__ import annotations

import time

from insight import totp

_last_step = 0


def next_code(secret: str) -> str:
    """Use a fresh step inside the existing clock-drift window, waiting if the last one was consumed."""
    global _last_step
    step = max(totp.time_step() + 1, _last_step + 1)
    while step > totp.time_step() + 1:
        time.sleep(min(1.0, step * totp.PERIOD - time.time()))
    _last_step = step
    return totp.code_at(secret, step)
