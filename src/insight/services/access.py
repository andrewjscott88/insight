"""API keys, the operator's second factor and signed-in sessions."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .. import totp
from ..mfa_crypto import decrypt_seed, encrypt_seed
from ..models import (
    OperatorMfa,
    OperatorSession,
    User,
)
from .audit import audit
from .common import stamp


def mfa_paired(db: Session) -> bool:
    return db.scalar(select(func.count()).select_from(OperatorMfa)) != 0


def pair_mfa(db: Session, secret: str, confirmed_step: int, *, session_secret: str) -> None:
    """Store a confirmed authenticator-app secret. Raises ``ValueError`` if an app is already paired.

    ``confirmed_step`` (the code the operator typed to prove the app was set up) is recorded as used, so that
    code cannot also sign in.
    """
    if mfa_paired(db):
        raise ValueError('An authenticator app is already paired; reset it first to pair a new one')
    row = OperatorMfa(secret=encrypt_seed(secret, session_secret), last_step=confirmed_step)
    db.add(row)
    db.flush()
    audit(db, 'mfa.pair', row.id)


def reset_mfa(db: Session) -> bool:
    """Forget the paired app (e.g. a lost phone); ``False`` when none was paired."""
    rows = list(db.scalars(select(OperatorMfa)))
    for row in rows:
        db.delete(row)
        audit(db, 'mfa.reset', row.id)
    return bool(rows)


def verify_mfa_code(db: Session, code: str, at: float | None = None, *, session_secret: str) -> bool:
    """True for a current code of the paired app that has not been used yet (it is then marked used).

    False when no app is paired (fail closed). A replayed code, or any code from an older time step than the
    last accepted one, is refused. Call it only after the password was verified, so guesses do not burn codes.
    """
    row = db.scalar(select(OperatorMfa).with_for_update())
    if row is None:
        return False
    try:
        seed = decrypt_seed(row.secret, session_secret)
        step = totp.matching_step(seed, code, at, after=row.last_step)
    except ValueError:
        # An unreadable pairing must still require the second factor. Leave it intact for recovery.
        return False
    if step is None:
        return False
    row.last_step = step
    return True


# --------------------------------------------------------------------------- signed-in sessions (review B4)

#: How long a sign-in lasts, whatever the browser does in between (also the cookie's lifetime).
SESSION_TTL: Final = timedelta(hours=8)


def session_binding(session_secret: str, password: str, mfa: bool) -> str:
    """A keyed fingerprint of what a sign-in proved. Stored session hashes include it, so changing the
    password or turning MFA on or off ends every session, as the restart such a change needs always did."""
    message = f'{password}\0{"mfa" if mfa else "password"}'.encode()
    return hmac.new(session_secret.encode(), message, hashlib.sha256).hexdigest()


def _session_hash(session_id: str, binding: str) -> str:
    return hashlib.sha256(f'{binding}:{session_id}'.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class SessionPrincipal:
    """Who a stored session belongs to (ADR 0046)."""

    #: The person (``users.id``); ``None`` for the built-in operator's password sign-in.
    user_id: str | None
    #: ``viewer``, ``analyst`` or ``admin``; ``None`` while the person waits for an admin's approval.
    role: str | None


#: The built-in operator: the password sign-in, an admin.
OPERATOR_PRINCIPAL: Final = SessionPrincipal(None, 'admin')


def start_operator_session(
    db: Session, *, binding: str, at: datetime, replaces: str | None = None, user_id: str | None = None
) -> str:
    """Store a new session and return its ID for the cookie; only a keyed hash of the ID is stored.

    ``replaces`` is the ID the browser had before, which ends here, so a sign-in never keeps an old ID
    (session fixation). Expired sessions are deleted on the way. ``user_id`` names the person who signed in
    (``None``: the operator).
    """
    if replaces:
        end_operator_session(db, replaces, binding=binding)
    db.execute(delete(OperatorSession).where(OperatorSession.expires_at <= stamp(at)))
    session_id = secrets.token_urlsafe(32)
    db.add(
        OperatorSession(
            id_hash=_session_hash(session_id, binding),
            created_at=stamp(at),
            expires_at=stamp(at + SESSION_TTL),
            user_id=user_id,
        )
    )
    return session_id


def session_principal(db: Session, session_id: str, *, binding: str, at: datetime) -> SessionPrincipal | None:
    """Who ``session_id`` signs in, while it names a stored, unexpired session made under the current
    credentials; ``None`` otherwise, and for a disabled or removed person."""
    if not session_id:
        return None
    row = db.get(OperatorSession, _session_hash(session_id, binding))
    if row is None or row.expires_at <= stamp(at):
        return None
    if row.user_id is None:
        return OPERATOR_PRINCIPAL
    user = db.get(User, row.user_id)
    if user is None or user.disabled:
        return None
    return SessionPrincipal(user.id, user.role)


def operator_session_valid(db: Session, session_id: str, *, binding: str, at: datetime) -> bool:
    """True while ``session_id`` names a stored, unexpired session made under the current credentials."""
    return session_principal(db, session_id, binding=binding, at=at) is not None


def end_operator_session(db: Session, session_id: str, *, binding: str) -> None:
    """Sign one browser out (nothing happens for an unknown ID)."""
    db.execute(delete(OperatorSession).where(OperatorSession.id_hash == _session_hash(session_id, binding)))


def sign_out(db: Session, session_id: str, *, binding: str, everywhere: bool) -> int:
    """Sign this browser out or, with ``everywhere``, every browser of the same person (the operator's, or
    one person's; other people stay signed in). Returns how many sessions ended everywhere (0 otherwise).
    The audit event names the person signing out."""
    row = db.get(OperatorSession, _session_hash(session_id, binding)) if session_id else None
    if row is None:
        return 0
    if not everywhere:
        end_operator_session(db, session_id, binding=binding)
        return 0
    db.info['actor'] = 'operator' if row.user_id is None else f'user:{row.user_id}'
    return end_own_sessions(db, row.user_id)


def end_own_sessions(db: Session, user_id: str | None) -> int:
    """Sign one person out of every browser: ``user_id``, or the operator when ``None``. Audited as
    ``session.end_all`` with the number of sessions that were open; other people stay signed in."""
    owner = OperatorSession.user_id.is_(None) if user_id is None else OperatorSession.user_id == user_id
    count = db.scalar(select(func.count()).select_from(OperatorSession).where(owner)) or 0
    db.execute(delete(OperatorSession).where(owner))
    audit(db, 'session.end_all', user_id or 'operator', f'{count} session(s) ended')
    return count


def end_all_operator_sessions(db: Session) -> int:
    """Sign everyone out of every browser. Audited as ``session.end_all`` with the number of sessions."""
    count = db.scalar(select(func.count()).select_from(OperatorSession)) or 0
    db.execute(delete(OperatorSession))
    audit(db, 'session.end_all', 'everyone', f'{count} session(s) ended')
    return count


def count_operator_sessions(db: Session, *, at: datetime) -> int:
    """Unexpired sessions (some may belong to an earlier password and no longer work)."""
    return (
        db.scalar(
            select(func.count()).select_from(OperatorSession).where(OperatorSession.expires_at > stamp(at))
        )
        or 0
    )
