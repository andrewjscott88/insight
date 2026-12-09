"""The secure container fixture must exercise its verified public TLS path."""

from __future__ import annotations

import json
import ssl
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from scripts import container_test_setup


@pytest.fixture
def fixture_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, str], Path]:
    directory = tmp_path / 'tls'
    actual_run = container_test_setup.run

    def run(*command: str, data: bytes | None = None, env: Mapping[str, str] | None = None) -> bytes:
        if command[0] == 'docker':
            return b''
        return actual_run(*command, data=data)

    with monkeypatch.context() as setup_patch:
        setup_patch.delenv('GITHUB_ENV', raising=False)
        setup_patch.setattr(container_test_setup, 'run', run)
        setup_patch.setattr(container_test_setup, 'release_refuses_open_access', lambda _image: None)
        setup_patch.setattr(
            container_test_setup, 'wait_until_https_ready', lambda *_args, **_kwargs: None, raising=False
        )
        values = container_test_setup.start('synthetic-test-image', directory, max_tlp='AMBER+STRICT')
    return values, directory


@contextmanager
def tls_server(directory: Path) -> Iterator[tuple[int, list[str | None]]]:
    names: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({'status': 'ok'}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *args: object) -> None:
            return

    def server_name(
        _socket: ssl.SSLSocket | ssl.SSLObject, name: str | None, _context: ssl.SSLContext
    ) -> int | None:
        names.append(name)
        # Like the proxy on its Docker address, this server has no certificate for an empty SNI name.
        return None if name == 'localhost' else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / 'cert.pem', directory / 'key.pem')
    context.sni_callback = server_name
    server = HTTPServer(('127.0.0.1', 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
    thread.start()
    try:
        yield server.server_port, names
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def test_fixture_https_url_sends_the_certificate_name(
    fixture_values: tuple[dict[str, str], Path],
) -> None:
    """Regression: the IP URL sent no SNI, so the container proxy had no matching certificate."""
    values, directory = fixture_values
    host = urlsplit(values['INSIGHT_E2E_URL']).hostname
    context = ssl.create_default_context(cafile=values['INSIGHT_E2E_CA_FILE'])
    with tls_server(directory) as (port, names):
        with httpx.Client(base_url=f'https://{host}:{port}', verify=context, trust_env=False) as client:
            response = client.get('/health')
        assert response.status_code == 200
        assert response.json() == {'status': 'ok'}
        assert names == ['localhost']


def test_https_readiness_verifies_the_same_named_ca_route(
    fixture_values: tuple[dict[str, str], Path],
) -> None:
    values, directory = fixture_values
    with tls_server(directory) as (port, names):
        container_test_setup.wait_until_https_ready(
            f'https://localhost:{port}', Path(values['INSIGHT_E2E_CA_FILE'])
        )
        assert names == ['localhost']


def test_https_readiness_refuses_an_untrusted_proxy_certificate(
    fixture_values: tuple[dict[str, str], Path], tmp_path: Path
) -> None:
    """Regression: internal HTTP readiness never verified the certificate presented by the TLS proxy."""
    _, directory = fixture_values
    unrelated_ca = tmp_path / 'unrelated-ca.pem'
    container_test_setup.run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '1',
        '-keyout',
        str(tmp_path / 'unrelated-ca.key'),
        '-out',
        str(unrelated_ca),
        '-subj',
        '/CN=Unrelated synthetic test CA',
        '-addext',
        'keyUsage=critical,keyCertSign,cRLSign',
    )
    with (
        tls_server(directory) as (port, _names),
        pytest.raises(RuntimeError, match='verified TLS: SSLCertVerificationError'),
    ):
        container_test_setup.wait_until_https_ready(f'https://localhost:{port}', unrelated_ca)


def test_runner_environment_refuses_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: the runner environment writer followed links before appending generated credentials."""
    destination = tmp_path / 'other-file'
    destination.write_text('unchanged\n')
    env_file = tmp_path / 'github-env'
    env_file.symlink_to(destination)
    monkeypatch.setenv('GITHUB_ENV', str(env_file))
    monkeypatch.setattr(
        container_test_setup, 'start', lambda *_args, **_kwargs: {'A': 'synthetic-test-value'}
    )
    with pytest.raises(OSError, match='symbolic links'):
        container_test_setup.main(['--image', 'synthetic-test-image', '--directory', str(tmp_path)])
    assert destination.read_text() == 'unchanged\n'


def test_setup_does_not_leave_a_second_plaintext_credential_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: unused test-config.json exposed generated credentials before its later chmod."""
    values = {'INSIGHT_E2E_URL': 'https://localhost:8443', 'INSIGHT_E2E_PASSWORD': 'synthetic-test-value'}
    monkeypatch.setattr(container_test_setup, 'start', lambda *_args, **_kwargs: values)
    monkeypatch.delenv('GITHUB_ENV', raising=False)
    assert container_test_setup.main(['--image', 'synthetic-test-image', '--directory', str(tmp_path)]) == 0
    assert not (tmp_path / 'test-config.json').exists()


def test_runner_environment_is_private_before_credentials_are_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: appending generated credentials inherited an existing runner file's broad mode."""
    values = {'INSIGHT_E2E_PASSWORD': 'synthetic-test-value'}
    env_file = tmp_path / 'github-env'
    env_file.touch(mode=0o644)
    env_file.chmod(0o644)
    monkeypatch.setenv('GITHUB_ENV', str(env_file))
    monkeypatch.setattr(container_test_setup, 'start', lambda *_args, **_kwargs: values)
    assert container_test_setup.main(['--image', 'synthetic-test-image', '--directory', str(tmp_path)]) == 0
    assert env_file.stat().st_mode & 0o777 == 0o600
    assert env_file.read_text() == 'INSIGHT_E2E_PASSWORD=synthetic-test-value\n'
