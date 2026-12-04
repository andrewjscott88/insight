"""Capture the actual current-client download payload, without a browser or a temporary file route."""

from io import BytesIO

import pytest
from nicegui import ui
from nicegui.testing.user import User
from pypdf import PdfReader

Download = tuple[bytes, str | None, str]


def record_downloads(user: User, monkeypatch: pytest.MonkeyPatch) -> list[Download]:
    downloads: list[Download] = []

    def content(payload: bytes | str, filename: str | None = None, media_type: str = '') -> None:
        assert ui.context.client is user.client
        assert isinstance(payload, bytes)
        downloads.append((payload, filename, media_type))

    # The public call stays stable when NiceGUI changes how its test user simulates downloads.
    monkeypatch.setattr(ui.download, 'content', content)
    return downloads


def download_text(download: Download) -> str:
    payload, filename, media_type = download
    assert filename is not None
    if filename.endswith('.pdf'):
        assert media_type == 'application/pdf'
        assert payload.startswith(b'%PDF-')
        return '\n'.join(page.extract_text() for page in PdfReader(BytesIO(payload)).pages)
    assert filename.endswith('.md')
    assert media_type == 'text/markdown'
    return payload.decode('utf-8')
