"""Environment-driven application settings."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Self, cast

from .appearance import DEFAULT_THEME, Theme, parse_theme
from .build_mode import RELEASE_IMAGE
from .csp import CspMode, parse_csp
from .oidc_settings import OidcSettings
from .schemas import TLP, TLP_LEVELS

MIN_PASSWORD_LENGTH = 12
MIN_SECRET_LENGTH = 32
DEFAULT_ALLOWED_HOSTS = ('localhost', '127.0.0.1')
#: Host names that only this machine uses. Any other allowed host suggests the internet can reach Insight.
LOCAL_HOSTS: Final = frozenset({'localhost', '127.0.0.1', '::1', '[::1]', 'testserver'})
#: Most restrictive label this instance stores by default. TLP:RED is for named recipients only and should not
#: sit on an internet-facing server unless the operator decides otherwise (``INSIGHT_MAX_TLP=RED``).
DEFAULT_MAX_TLP: TLP = 'AMBER+STRICT'


def parse_max_tlp(value: str) -> TLP:
    """``INSIGHT_MAX_TLP``: a TLP label (case-insensitive); empty means the default."""
    label = value.strip().upper() or DEFAULT_MAX_TLP
    if label not in TLP_LEVELS:
        raise RuntimeError(f'INSIGHT_MAX_TLP must be one of {", ".join(TLP_LEVELS)}; got {value!r}')
    return cast(TLP, label)


def parse_mfa(value: str) -> bool:
    """``INSIGHT_MFA``: ``on`` requires an authenticator-app code at sign-in. Default (empty): ``on``.

    Strict, because a typo such as ``INSIGHT_MFA=onn`` must not silently leave sign-in password-only.
    """
    word = value.strip().lower()
    if word in {'off', '0', 'false', 'no'}:
        return False
    if word in {'', 'on', '1', 'true', 'yes'}:
        return True
    raise RuntimeError(f'INSIGHT_MFA must be "on" or "off"; got {value!r}')


def parse_run_jobs(value: str) -> bool:
    """``INSIGHT_RUN_JOBS``: ``on`` (default) runs scheduled syncs in this process; ``off`` does not.

    Use ``off`` for every process but one if you ever run several. Strict, like ``INSIGHT_MFA``.
    """
    choice = value.strip().lower()
    if choice in {'', 'on'}:
        return True
    if choice == 'off':
        return False
    raise RuntimeError(f'INSIGHT_RUN_JOBS must be "on" or "off"; got {value!r}')


def parse_require_hardened(value: str) -> bool | None:
    """``INSIGHT_REQUIRE_HARDENED``: ``on`` refuses to start without secure cookies and MFA (TIP 0.3).

    Default (empty): determined by the bind address. Strict, because a typo such as
    ``INSIGHT_REQUIRE_HARDENED=onn`` must not silently drop the check.
    """
    word = value.strip().lower()
    if not word:
        return None
    if word in {'off', '0', 'false', 'no'}:
        return False
    if word in {'on', '1', 'true', 'yes'}:
        return True
    raise RuntimeError(f'INSIGHT_REQUIRE_HARDENED must be "on" or "off"; got {value!r}')


def loopback_bind(host: str) -> bool:
    """Only a literal loopback address is safe without network resolution.

    Unknown host names and wildcard binds need hardening. IPv4-mapped loopback addresses still bind
    locally. The CLI converts its localhost alias before both this check and the actual listener.
    Do not consult DNS: a changing answer must never turn an open workspace into a public one.
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped.is_loopback
    return address.is_loopback


def parse_dev_no_auth(value: str) -> bool:
    """Explicit temporary password-free browser access; a typo must never enable it."""
    choice = value.strip().lower()
    if choice in {'', 'off'}:
        return False
    if choice == 'on':
        return True
    raise RuntimeError(f'INSIGHT_DEV_NO_AUTH must be "on" or "off"; got {value!r}')


def parse_public_view(value: str) -> bool:
    """``INSIGHT_PUBLIC_VIEW``: the read-only public view (ADR 0046); a typo must never enable it."""
    choice = value.strip().lower()
    if choice in {'', 'off'}:
        return False
    if choice == 'on':
        return True
    raise RuntimeError(f'INSIGHT_PUBLIC_VIEW must be "on" or "off"; got {value!r}')


def parse_trusted_proxies(value: str) -> tuple[str, ...]:
    """``INSIGHT_TRUSTED_PROXIES``: comma-separated IP addresses or CIDR networks of the reverse proxy.

    Validated strictly because uvicorn silently ignores entries it cannot parse (``10.0.0.1/8`` would trust
    nothing, without an error). ``*`` is refused: it would let any client forge its address and scheme.
    """
    entries = tuple(item for item in (x.strip() for x in value.split(',')) if item)
    for entry in entries:
        if entry == '*':
            raise RuntimeError(
                'INSIGHT_TRUSTED_PROXIES=* would let any client forge its address; list the proxy addresses'
            )
        try:
            if '/' in entry:
                ipaddress.ip_network(entry)  # strict: host bits must be zero, e.g. 172.18.0.0/16
            else:
                ipaddress.ip_address(entry)
        except ValueError as exc:
            raise RuntimeError(
                f'INSIGHT_TRUSTED_PROXIES: {entry!r} is not an IP address or network (e.g. 172.18.0.0/16)'
            ) from exc
    return entries


def database_url_from_env(environ: Mapping[str, str] | None = None) -> str:
    """``INSIGHT_DATABASE_URL`` or the default SQLite file under ``INSIGHT_DATA_DIR`` (created if needed)."""
    env = os.environ if environ is None else environ
    if url := env.get('INSIGHT_DATABASE_URL', ''):
        return url
    # Only touch the filesystem when the default SQLite location is actually used.
    data = Path(env.get('INSIGHT_DATA_DIR', 'data'))
    data.mkdir(parents=True, exist_ok=True)
    return f'sqlite:///{data / "insight.db"}'


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable runtime configuration. Construct directly in tests, or via :meth:`from_env`."""

    database_url: str
    password: str
    session_secret: str
    secure_cookies: bool = False
    allowed_hosts: tuple[str, ...] = (*DEFAULT_ALLOWED_HOSTS, 'testserver')
    #: Seconds each failed sign-in waits before answering (sign-ins are checked one at a time).
    failed_login_delay: float = 1.0
    #: Reverse proxies whose ``X-Forwarded-For``/``X-Forwarded-Proto`` headers are believed. Empty: none.
    trusted_proxies: tuple[str, ...] = ()
    #: Reports whose (possibly raised) label is more restrictive are refused on upload (API and workspace).
    max_tlp: TLP = DEFAULT_MAX_TLP
    #: Require an authenticator-app code at sign-in (``INSIGHT_MFA=on``). On by default. When on, an app
    #: must be paired (``insight mfa setup``); until then sign-in is refused, never silently password-only.
    mfa: bool = True
    #: Colour theme for browsers that have not picked one in the workspace (``INSIGHT_THEME``): ``system``
    #: follows the device's light/dark preference. A choice made in the workspace overrides it per device.
    theme: Theme = DEFAULT_THEME
    #: Run the background job runner (scheduled syncs) in this process (``INSIGHT_RUN_JOBS``, default ``on``).
    #: Off when constructed directly, so tests and tools never start it by accident.
    run_jobs: bool = False
    #: Temporary open browser access for development. Off by default, including on public deployments.
    #: Credentials are retained; turning this off ends sessions granted while it was on.
    dev_no_auth: bool = False
    #: Refuse to start unless the settings a public deployment needs are on (``INSIGHT_REQUIRE_HARDENED``).
    require_hardened: bool | None = None
    #: The actual listening host, supplied by ``insight serve --host`` before the server is started.
    bind_host: str = '127.0.0.1'
    #: Visitors who are not signed in read the workspace as viewers, TLP:CLEAR only (``INSIGHT_PUBLIC_VIEW``,
    #: ADR 0046). Needs ``INSIGHT_MAX_TLP=CLEAR``; replaces temporary open access, so not with it.
    public_view: bool = False
    #: Sign-in through an OpenID Connect provider (``INSIGHT_OIDC_*``, ADR 0046); ``None``: password only.
    oidc: OidcSettings | None = None
    #: Strict browser policy: report violations for one release; opt in to enforcement (ADR 0054).
    csp: CspMode = 'report'

    @property
    def hardening_required(self) -> bool:
        """An explicit choice wins; otherwise every non-loopback bind requires hardening."""
        return not loopback_bind(self.bind_host) if self.require_hardened is None else self.require_hardened

    @property
    def password_sign_in(self) -> bool:
        """The built-in password remains available unless the provider is the only sign-in method."""
        return self.oidc is None or not self.oidc.sso_only

    def __post_init__(self) -> None:
        parse_csp(self.csp)
        if self.dev_no_auth and RELEASE_IMAGE:
            raise RuntimeError('The release image refuses INSIGHT_DEV_NO_AUTH=on; use INSIGHT_PUBLIC_VIEW')
        if self.dev_no_auth and not loopback_bind(self.bind_host):
            raise RuntimeError('INSIGHT_DEV_NO_AUTH=on is only allowed on a loopback bind')
        if self.dev_no_auth and self.mfa:
            raise RuntimeError('INSIGHT_DEV_NO_AUTH=on requires INSIGHT_MFA=off')
        if self.public_view and self.dev_no_auth:
            raise RuntimeError(
                'INSIGHT_PUBLIC_VIEW=on replaces INSIGHT_DEV_NO_AUTH=on: turn temporary open access off'
            )
        if self.oidc is not None and self.dev_no_auth:
            raise RuntimeError('INSIGHT_OIDC_ISSUER cannot be used with INSIGHT_DEV_NO_AUTH=on')
        if self.public_view and self.max_tlp != 'CLEAR':
            raise RuntimeError(
                'INSIGHT_PUBLIC_VIEW=on requires INSIGHT_MAX_TLP=CLEAR, so nothing above TLP:CLEAR is stored'
            )
        if self.hardening_required and (gaps := self.hardening_gaps()):
            raise RuntimeError(
                'INSIGHT_REQUIRE_HARDENED is on, so Insight will not start: '
                + '; '.join(gaps)
                + '. See docs/RUNBOOK.md, "Reverse proxy".'
            )

    def hardening_gaps(self) -> list[str]:
        """Settings a public deployment should not run with (TIP 0.3), in plain words. Empty when hardened.

        An enabled but unpaired authenticator is not a gap here: sign-in is refused until one is paired.
        """
        gaps = []
        if not self.secure_cookies:
            gaps.append('INSIGHT_SECURE_COOKIES is off, so the sign-in cookie may travel over plain HTTP')
        if self.password_sign_in and not self.mfa:
            gaps.append('INSIGHT_MFA is off, so the password alone signs in')
        if self.dev_no_auth:
            gaps.append('INSIGHT_DEV_NO_AUTH is on, so anyone who reaches the site can use it')
        return gaps

    def public_hosts(self) -> list[str]:
        """Allowed host names that are not this machine's own (``*`` included)."""
        return [host for host in self.allowed_hosts if host.lower() not in LOCAL_HOSTS]

    def internet_facing(self) -> bool:
        """True when Insight answers to a non-local host name or trusts a reverse proxy."""
        return bool(not loopback_bind(self.bind_host) or self.trusted_proxies or self.public_hosts())

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, *, bind_host: str = '127.0.0.1') -> Self:
        """Build settings from ``INSIGHT_*`` environment variables.

        Raises ``RuntimeError`` when the operator password or session secret is missing or too short, or a
        setting is invalid.
        """
        env = os.environ if environ is None else environ
        password = env.get('INSIGHT_PASSWORD', '')
        secret = env.get('INSIGHT_SESSION_SECRET', '')
        if len(password) < MIN_PASSWORD_LENGTH or len(secret) < MIN_SECRET_LENGTH:
            raise RuntimeError(
                f'Set INSIGHT_PASSWORD ({MIN_PASSWORD_LENGTH}+ characters) and '
                f'INSIGHT_SESSION_SECRET ({MIN_SECRET_LENGTH}+ characters). See README.'
            )
        database_url = database_url_from_env(env)
        hosts = tuple(
            host for host in (x.strip() for x in env.get('INSIGHT_ALLOWED_HOSTS', '').split(',')) if host
        )
        AlertSettings.from_env(env)  # A wrong alert setting stops start-up, not the first alert.
        return cls(
            database_url=database_url,
            password=password,
            session_secret=secret,
            secure_cookies=env.get('INSIGHT_SECURE_COOKIES', '0').strip().lower() in {'1', 'true', 'yes'},
            allowed_hosts=hosts or DEFAULT_ALLOWED_HOSTS,
            trusted_proxies=parse_trusted_proxies(env.get('INSIGHT_TRUSTED_PROXIES', '')),
            max_tlp=parse_max_tlp(env.get('INSIGHT_MAX_TLP', '')),
            mfa=parse_mfa(env.get('INSIGHT_MFA', '')),
            theme=parse_theme(env.get('INSIGHT_THEME', '')),
            run_jobs=parse_run_jobs(env.get('INSIGHT_RUN_JOBS', '')),
            dev_no_auth=parse_dev_no_auth(env.get('INSIGHT_DEV_NO_AUTH', '')),
            require_hardened=parse_require_hardened(env.get('INSIGHT_REQUIRE_HARDENED', '')),
            bind_host=bind_host,
            public_view=parse_public_view(env.get('INSIGHT_PUBLIC_VIEW', '')),
            oidc=OidcSettings.from_env(env),
            csp=parse_csp(env.get('INSIGHT_CSP', '')),
        )


SMTP_SECURITY: Final = ('starttls', 'tls', 'none')
_LOCAL_RELAYS: Final = frozenset({'localhost', '127.0.0.1', '::1'})


@dataclass(frozen=True, slots=True)
class AlertSettings:
    """How alerts are sent (ADR 0022), read from the environment whenever alerts are sent or set up.

    E-mail needs ``INSIGHT_SMTP_HOST`` and ``INSIGHT_SMTP_FROM``. ``INSIGHT_PUBLIC_URL`` (the address people
    open Insight at) adds a link to each alert. Webhooks may only reach public internet addresses unless
    ``INSIGHT_ALERT_PRIVATE_TARGETS=on`` (for a chat or automation server on your own network).
    """

    public_url: str = ''
    smtp_host: str = ''
    smtp_port: int = 587
    smtp_username: str = ''
    smtp_password: str = ''
    smtp_from: str = ''
    #: ``starttls`` (default), ``tls`` (implicit TLS, usually port 465) or ``none`` (a relay on this host).
    smtp_security: str = 'starttls'
    private_targets: bool = False

    @property
    def email(self) -> bool:
        """Whether e-mail alerts can be sent."""
        return bool(self.smtp_host and self.smtp_from)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Self:
        """Raises ``RuntimeError`` for an invalid setting (a typo must not send alerts in the clear)."""
        env = os.environ if environ is None else environ
        public_url = env.get('INSIGHT_PUBLIC_URL', '').strip().rstrip('/')
        if public_url and not public_url.startswith(('https://', 'http://')):
            raise RuntimeError(f'INSIGHT_PUBLIC_URL must start with https:// or http://; got {public_url!r}')
        host = env.get('INSIGHT_SMTP_HOST', '').strip()
        security = env.get('INSIGHT_SMTP_SECURITY', '').strip().lower() or 'starttls'
        if security not in SMTP_SECURITY:
            choices = ', '.join(SMTP_SECURITY)
            raise RuntimeError(f'INSIGHT_SMTP_SECURITY must be one of {choices}; got {security!r}')
        if security == 'none' and host and host not in _LOCAL_RELAYS:
            raise RuntimeError(
                'INSIGHT_SMTP_SECURITY=none is only for a mail relay on this host (localhost).'
            )
        port = env.get('INSIGHT_SMTP_PORT', '').strip()
        if port and not (port.isdigit() and 0 < int(port) < 65536):
            raise RuntimeError(f'INSIGHT_SMTP_PORT must be a port number; got {port!r}')
        private = env.get('INSIGHT_ALERT_PRIVATE_TARGETS', '').strip().lower()
        if private not in {'', 'on', 'off'}:
            raise RuntimeError(f'INSIGHT_ALERT_PRIVATE_TARGETS must be "on" or "off"; got {private!r}')
        return cls(
            public_url=public_url,
            smtp_host=host,
            smtp_port=int(port) if port else (465 if security == 'tls' else 587),
            smtp_username=env.get('INSIGHT_SMTP_USERNAME', '').strip(),
            smtp_password=env.get('INSIGHT_SMTP_PASSWORD', ''),
            smtp_from=env.get('INSIGHT_SMTP_FROM', '').strip(),
            smtp_security=security,
            private_targets=private == 'on',
        )
