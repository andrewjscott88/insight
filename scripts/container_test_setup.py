"""Start a disposable TLS and MFA test instance with the image's security defaults intact.

Only synthetic credentials and a short-lived local certificate are generated. No application security
setting is switched off. Used by the CI container job and Milestone gate (ADR 0055).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import stat
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

CADDY = 'caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0'
FIXTURE_VARIABLES = (
    'INSIGHT_FIXTURE_PASSWORD',
    'INSIGHT_FIXTURE_SESSION_SECRET',
    'INSIGHT_FIXTURE_MFA_SECRET',
)
PAIR = """
import json, os, sys
from insight import services, totp
from insight.models import database
from insight.config import database_url_from_env
seed = json.load(sys.stdin)['secret']
engine, sessions = database(database_url_from_env(), session_secret=os.environ['INSIGHT_SESSION_SECRET'])
try:
    with sessions.begin() as db:
        services.set_actor(db, 'cli')
        step = totp.matching_step(seed, totp.code_at(seed, totp.time_step()))
        assert step is not None
        services.pair_mfa(db, seed, step, session_secret=os.environ['INSIGHT_SESSION_SECRET'])
finally:
    engine.dispose()
"""
WAIT = """
import time, urllib.error, urllib.request
for attempt in range(40):
    try:
        with urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=1) as response:
            assert response.status == 200
        break
    except (OSError, urllib.error.URLError):
        time.sleep(1)
else:
    raise RuntimeError('The test container did not become healthy')
"""


def run(*command: str, data: bytes | None = None, env: Mapping[str, str] | None = None) -> bytes:
    environment = dict(os.environ)
    environment.update(env or {})
    return subprocess.run(command, input=data, env=environment, check=True, capture_output=True).stdout


def release_refuses_open_access(image: str) -> None:
    """Even all explicit opt-outs and a loopback bind cannot enable it in the release image."""
    result = subprocess.run(
        [
            'docker',
            'run',
            '--rm',
            '--read-only',
            '--tmpfs',
            '/data',
            '--tmpfs',
            '/tmp',  # noqa: S108 — an isolated container tmpfs, never a host temporary file
            '--cap-drop',
            'ALL',
            '--security-opt',
            'no-new-privileges:true',
            '-e',
            'INSIGHT_PASSWORD',
            '-e',
            'INSIGHT_SESSION_SECRET',
            '-e',
            'INSIGHT_MFA=off',
            '-e',
            'INSIGHT_REQUIRE_HARDENED=off',
            '-e',
            'INSIGHT_DEV_NO_AUTH=on',
            '-e',
            'INSIGHT_RELEASE_IMAGE=off',
            image,
            'insight',
            'serve',
            '--host',
            '127.0.0.1',
        ],
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
        env={
            **os.environ,
            'INSIGHT_PASSWORD': secrets.token_urlsafe(24),
            'INSIGHT_SESSION_SECRET': secrets.token_urlsafe(48),
        },
    )
    if result.returncode == 0 or 'release image refuses INSIGHT_DEV_NO_AUTH=on' not in result.stderr:
        raise RuntimeError('The release image did not refuse open access before opening its listener')


def _fixture_credentials() -> tuple[str, str, str]:
    """Actions prepares and masks these before launch; local callers may generate them without logging."""
    password, session_secret, mfa_secret = (os.environ.get(name, '') for name in FIXTURE_VARIABLES)
    if any((password, session_secret, mfa_secret)):
        if (
            re.fullmatch(r'[A-Za-z0-9_-]{32,128}', password) is None
            or re.fullmatch(r'[A-Za-z0-9_-]{64,128}', session_secret) is None
            or re.fullmatch(r'[A-Z2-7]{32}', mfa_secret) is None
        ):
            raise RuntimeError(
                'Supply all three valid fixture credentials; no value is included in this error'
            )
        return password, session_secret, mfa_secret
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        raise RuntimeError('Actions must prepare and mask fixture credentials before starting the helper')
    return (
        secrets.token_urlsafe(24),
        secrets.token_urlsafe(48),
        base64.b32encode(secrets.token_bytes(20)).decode().rstrip('='),
    )


def start(image: str, directory: Path, *, max_tlp: str, csp: str | None = None) -> dict[str, str]:
    if csp not in (None, 'report', 'enforce'):
        raise ValueError('The test browser policy must be report or enforce')
    password, session_secret, mfa_secret = _fixture_credentials()
    release_refuses_open_access(image)
    # Refuse reuse and create privately before OpenSSL writes any key material.
    directory.mkdir(parents=True, mode=0o700)
    cert, key = directory / 'cert.pem', directory / 'key.pem'
    ca, ca_key = directory / 'ca.pem', directory / 'ca.key'
    run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '1',
        '-keyout',
        str(ca_key),
        '-out',
        str(ca),
        '-subj',
        '/CN=Insight synthetic test CA',
        '-addext',
        'keyUsage=critical,keyCertSign,cRLSign',
    )
    request, extensions = directory / 'site.csr', directory / 'site.ext'
    run(
        'openssl',
        'req',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        str(key),
        '-out',
        str(request),
        '-subj',
        '/CN=localhost',
    )
    extensions.write_text(
        'subjectAltName=DNS:localhost,IP:127.0.0.1\n'
        'basicConstraints=critical,CA:FALSE\n'
        'keyUsage=critical,digitalSignature,keyEncipherment\n'
        'extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n'
    )
    run(
        'openssl',
        'x509',
        '-req',
        '-in',
        str(request),
        '-CA',
        str(ca),
        '-CAkey',
        str(ca_key),
        '-CAcreateserial',
        '-out',
        str(cert),
        '-days',
        '1',
        '-extfile',
        str(extensions),
    )
    ca_key.unlink()
    request.unlink()
    key.chmod(0o600)
    public = run('openssl', 'x509', '-in', str(cert), '-pubkey', '-noout')
    der = run('openssl', 'pkey', '-pubin', '-outform', 'DER', data=public)
    spki = base64.b64encode(hashlib.sha256(der).digest()).decode()
    # Default Java localhost handshakes omit SNI; this throwaway proxy has one fixed certificate name.
    (directory / 'Caddyfile').write_text(
        '{\n  default_sni localhost\n}\n'
        'https://localhost, https://127.0.0.1 {\n'
        '  tls /certs/cert.pem /certs/key.pem\n'
        '  reverse_proxy insight:8080\n}\n'
    )
    run('docker', 'network', 'create', '--subnet', '172.29.0.0/24', 'insight-defaults')
    run(
        'docker',
        'run',
        '-d',
        '--name',
        'insight',
        '--network',
        'insight-defaults',
        '--read-only',
        '--tmpfs',
        '/tmp',  # noqa: S108 — an isolated container tmpfs, never a host temporary file
        '--cap-drop',
        'ALL',
        '--security-opt',
        'no-new-privileges:true',
        '-e',
        'INSIGHT_PASSWORD',
        '-e',
        'INSIGHT_SESSION_SECRET',
        '-e',
        'INSIGHT_SECURE_COOKIES=1',
        '-e',
        'INSIGHT_TRUSTED_PROXIES=172.29.0.10',
        '-e',
        f'INSIGHT_MAX_TLP={max_tlp}',
        *(('-e', f'INSIGHT_CSP={csp}') if csp is not None else ()),
        '-v',
        'insight-data:/data',
        image,
        env={'INSIGHT_PASSWORD': password, 'INSIGHT_SESSION_SECRET': session_secret},
    )
    run('docker', 'exec', 'insight', 'python', '-c', WAIT)
    run(
        'docker',
        'exec',
        '-i',
        'insight',
        'python',
        '-c',
        PAIR,
        data=json.dumps({'secret': mfa_secret}).encode(),
    )
    run(
        'docker',
        'run',
        '-d',
        '--name',
        'insight-proxy',
        '--network',
        'insight-defaults',
        '--ip',
        '172.29.0.10',
        '-p',
        '127.0.0.1:8443:443',
        '-v',
        f'{directory.resolve()}:/certs:ro',
        '-v',
        f'{directory.resolve() / "Caddyfile"}:/etc/caddy/Caddyfile:ro',
        CADDY,
    )
    # IP literals do not send TLS SNI. Behind Docker's port mapping Caddy would then look for a
    # certificate for its container address, rather than the certificate's localhost name.
    base_url = 'https://localhost:8443'
    wait_until_https_ready(base_url, ca)
    return {
        'INSIGHT_E2E_URL': base_url,
        'INSIGHT_E2E_PASSWORD': password,
        'INSIGHT_E2E_MFA_SECRET': mfa_secret,
        'INSIGHT_TEST_MFA_SECRET': mfa_secret,
        'INSIGHT_E2E_CA_FILE': str(ca.resolve()),
        'INSIGHT_E2E_TLS_SPKI': spki,
        'NODE_EXTRA_CA_CERTS': str(ca.resolve()),
    }


def wait_until_https_ready(base_url: str, ca_file: Path, *, timeout: float = 60.0) -> None:
    """Verify the same local TLS route that smoke and browser checks will use before declaring readiness."""
    address = urlsplit(base_url)
    if address.scheme != 'https' or address.hostname != 'localhost' or address.port is None:
        raise ValueError('The test TLS proxy must use an explicit HTTPS localhost port')
    context = ssl.create_default_context(cafile=ca_file)
    deadline = time.monotonic() + timeout
    last_problem = 'no response'
    while True:
        connection = http.client.HTTPSConnection(
            'localhost',
            address.port,
            timeout=max(0.001, min(2.0, deadline - time.monotonic())),
            context=context,
        )
        try:
            connection.request('GET', '/health')
            response = connection.getresponse()
            if response.status == 200:
                body = response.read(1025)
                if len(body) > 1024 or json.loads(body) != {'status': 'ok'}:
                    raise RuntimeError('The test TLS proxy returned an invalid health response')
                return
            last_problem = f'HTTP {response.status}'
        except ssl.SSLError as exc:
            # A certificate or handshake failure is a fixture defect, not a reason to waive verification.
            raise RuntimeError(f'The test TLS proxy failed verified TLS: {type(exc).__name__}') from exc
        except (OSError, http.client.HTTPException) as exc:
            last_problem = type(exc).__name__
        finally:
            connection.close()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                f'The test TLS proxy did not become healthy within {timeout:.0f}s: {last_problem}'
            )
        time.sleep(min(1.0, remaining))


def _write_runner_environment(path: Path, values: Mapping[str, str]) -> None:
    """The runner needs these values; restrict its existing file before appending any credentials."""
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_uid != os.getuid() or details.st_nlink != 1:
            raise RuntimeError('The runner environment must be a regular file owned by the current user')
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, 'a') as file:
            descriptor = -1
            file.writelines(f'{name}={value}\n' for name, value in values.items())
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--image', required=True)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--max-tlp', default='AMBER+STRICT')
    parser.add_argument(
        '--csp', choices=('report', 'enforce'), help='test browser policy; omitted keeps the image default'
    )
    args = parser.parse_args(argv)
    values = start(args.image, args.directory, max_tlp=args.max_tlp, csp=args.csp)
    if path := os.environ.get('GITHUB_ENV'):
        _write_runner_environment(Path(path), values)
    print('Secure test instance started; TLS and paired MFA use the image defaults.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
