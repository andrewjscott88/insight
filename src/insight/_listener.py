"""Actual single-worker CLI listener context; never an operator-supplied environment claim."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_BIND: ContextVar[str] = ContextVar('insight_listener_bind', default='unknown')


def current_bind() -> str:
    """A direct ASGI factory has no known socket address and must require hardening."""
    return _BIND.get()


@contextmanager
def bind_context(host: str) -> Iterator[None]:
    """Carry the CLI's actual host into its in-process, single-worker Uvicorn factory."""
    token = _BIND.set(host)
    try:
        yield
    finally:
        _BIND.reset(token)
