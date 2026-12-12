"""The authenticated guide API keeps one shared limits block in every representation."""

from __future__ import annotations

import re
from io import BytesIO

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader

from .test_threat_guides_api import key


@pytest.mark.parametrize('format', ['json', 'md', 'pdf'])
@pytest.mark.parametrize('ref', ['G1004', 'G0069'], ids=['no-queries', 'with-queries'])
def test_limits_and_query_notes_follow_the_actual_guide(
    app: FastAPI, client: TestClient, ref: str, format: str
) -> None:
    """Regression: JSON and both downloads advertised platforms even when an actor had no query."""
    response = client.get(
        f'/api/hunt-guides/actor/{ref}?format={format}', headers=key(app, access='read', max_tlp='CLEAR')
    )
    assert response.status_code == 200
    content = (
        '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
        if format == 'pdf'
        else response.text
    )
    assert content.count('Gaps and limits') == 1
    assert content.count('No search, exploit or rule has run.') == 1
    if format == 'json':
        limits = next(
            section for section in response.json()['sections'] if section['title'] == 'Gaps and limits'
        )
        assert len(limits['lines']) == 4
        assert response.json()['tlp'] == 'CLEAR'
    else:
        assert 'TLP:CLEAR' in content
    if ref == 'G1004':
        assert not re.search(r'\b(?:KQL|SPL|EQL|Lucene)\b', content, re.IGNORECASE)
        assert 'Example queries keep their original syntax' not in content
    else:
        assert 'have not been verified against your systems' in content
