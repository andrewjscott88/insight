"""Start a disposable TLS and MFA test instance with the image's security defaults intact.

Only synthetic credentials and a short-lived local certificate are generated. No application security
setting is switched off. Used by the CI container job and Milestone gate (ADR 0055).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
from collections.abc import Sequence
from pathlib import Path

CADDY = 'caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0'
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


def run(*command: str, data: bytes | None = None) -> bytes:
    return subprocess.run(command, input=data, check=True, capture_output=True).stdout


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
            'INSIGHT_PASSWORD=synthetic-container-test-password',
            '-e',
            'INSIGHT_SESSION_SECRET=synthetic-container-test-session-secret',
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
    )
    if result.returncode == 0 or 'release image refuses INSIGHT_DEV_NO_AUTH=on' not in result.stderr:
        raise RuntimeError('The release image did not refuse open access before opening its listener')


def start(image: str, directory: Path, *, max_tlp: str) -> dict[str, str]:
    release_refuses_open_access(image)
    directory.mkdir(parents=True, exist_ok=True)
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
    (directory / 'Caddyfile').write_text(
        'https://localhost, https://127.0.0.1 {\n'
        '  tls /certs/cert.pem /certs/key.pem\n'
        '  reverse_proxy insight:8080\n}\n'
    )
    password, session_secret = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    mfa_secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
    if os.environ.get('GITHUB_ENV'):
        for value in (password, session_secret, mfa_secret):
            print(f'::add-mask::{value}', flush=True)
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
        f'INSIGHT_PASSWORD={password}',
        '-e',
        f'INSIGHT_SESSION_SECRET={session_secret}',
        '-e',
        'INSIGHT_SECURE_COOKIES=1',
        '-e',
        'INSIGHT_TRUSTED_PROXIES=172.29.0.10',
        '-e',
        f'INSIGHT_MAX_TLP={max_tlp}',
        '-v',
        'insight-data:/data',
        image,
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
    return {
        'INSIGHT_E2E_URL': 'https://127.0.0.1:8443',
        'INSIGHT_E2E_PASSWORD': password,
        'INSIGHT_E2E_MFA_SECRET': mfa_secret,
        'INSIGHT_TEST_MFA_SECRET': mfa_secret,
        'INSIGHT_E2E_CA_FILE': str(ca.resolve()),
        'INSIGHT_E2E_TLS_SPKI': spki,
        'NODE_EXTRA_CA_CERTS': str(ca.resolve()),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--image', required=True)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--max-tlp', default='AMBER+STRICT')
    args = parser.parse_args(argv)
    values = start(args.image, args.directory, max_tlp=args.max_tlp)
    output = args.directory / 'test-config.json'
    output.write_text(json.dumps(values))
    output.chmod(0o600)
    if path := os.environ.get('GITHUB_ENV'):
        with Path(path).open('a') as file:
            file.writelines(f'{name}={value}\n' for name, value in values.items())
    print('Secure test instance started; TLS and paired MFA use the image defaults.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
