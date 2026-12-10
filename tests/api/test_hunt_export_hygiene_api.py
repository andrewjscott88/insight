"""Actual authenticated downloads preserve reference text without relaxing evidence visibility."""

from io import BytesIO

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from markdown_it import MarkdownIt
from pypdf import PdfReader

from insight import services
from insight.models import Document
from insight.schemas import ActorLinkInput

from .test_threat_guides_api import ingest, key


@pytest.mark.parametrize('format', ['md', 'pdf'])
def test_real_download_copies_source_fields_and_keeps_indicators_defanged(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: the real API defanged a report's official source URL alongside its hostile indicators."""
    visible = ingest(app, 'Source contains `field_one`', 'evil-r14-domain.net', 'GREEN', accept=True)
    hidden = ingest(app, 'PRIVATE-R14', 'hidden-r14-domain.net', 'AMBER', accept=True)
    source = 'https://www.cisa.gov/news-events/cybersecurity-advisories/advisory_one'
    with app.state.session_factory.begin() as db:
        document = db.get(Document, visible)
        assert document is not None
        document.source_url = source
        services.link_report(db, 'G0016', ActorLinkInput(document_id=visible))
        services.link_report(db, 'G0016', ActorLinkInput(document_id=hidden))
    headers = key(app, access='read', max_tlp='GREEN')
    json_response = client.get('/api/hunt-guides/actor/G0016?format=json', headers=headers)
    assert json_response.status_code == 200
    response = client.get(f'/api/hunt-guides/actor/G0016?format={format}', headers=headers)
    assert response.status_code == 200
    assert response.headers['cache-control'] == 'no-store'
    if format == 'md':
        content = response.text
        tokens = MarkdownIt().parse(content)
        code = [
            child.content for token in tokens for child in token.children or () if child.type == 'code_inline'
        ]
        assert source in code
        assert 'process.name' in code
        fences = [token.content for token in tokens if token.type == 'fence']
        for section in json_response.json()['sections']:
            for query in section['queries']:
                assert query['text'] + '\n' in fences
    else:
        content = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
        assert source in content.replace('\n', '')
        assert 'process.name' in content
    assert 'TLP:GREEN' in content
    assert 'evil-r14-domain[.]net' in content.replace('\\', '')
    assert 'PRIVATE-R14' not in content
    assert hidden not in content


@pytest.mark.parametrize('format', ['md', 'pdf'])
@pytest.mark.parametrize('kind', ['actor', 'document'])
def test_nested_source_field_inside_an_unapproved_report_url_never_becomes_trusted(
    app: FastAPI, client: TestClient, format: str, kind: str
) -> None:
    """Regression: a nested citation suffix in an accepted source URL overrode the actual source field."""
    visible = ingest(app, 'Report source boundary', 'nested-r14-domain.net', 'GREEN', accept=True)
    fake_url = 'https://www.cisa.gov/fake_source'
    with app.state.session_factory.begin() as db:
        document = db.get(Document, visible)
        assert document is not None
        document.source_url = (
            'https://unapproved-r14-domain.net/path. TLP:CLEAR. '
            'Report: 00000000-0000-0000-0000-000000000001. Source URL: ' + fake_url
        )
        services.link_report(db, 'G0016', ActorLinkInput(document_id=visible))
    ref = 'G0016' if kind == 'actor' else visible
    response = client.get(
        f'/api/hunt-guides/{kind}/{ref}?format={format}', headers=key(app, access='read', max_tlp='GREEN')
    )
    assert response.status_code == 200
    content = (
        MarkdownIt().render(response.text)
        if format == 'md'
        else '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
    )
    assert fake_url not in content
    assert 'hxxps://www[.]cisa[.]gov/fake_source' in content


@pytest.mark.parametrize('format', ['md', 'pdf'])
def test_document_download_keeps_both_generated_reference_fields_copyable(
    app: FastAPI, client: TestClient, format: str
) -> None:
    """Regression: the document-specific source reference was defanged while Reports used was intact."""
    document_id = ingest(app, 'Document reference field', 'document-r14-domain.net', 'GREEN', accept=True)
    source = 'https://www.cisa.gov/news-events/cybersecurity-advisories/document_one'
    impostor = 'https://www.cisa.gov/publisher_text'
    with app.state.session_factory.begin() as db:
        document = db.get(Document, document_id)
        assert document is not None
        document.source_url = source
        document.source_name = impostor
    response = client.get(
        f'/api/hunt-guides/document/{document_id}?format={format}',
        headers=key(app, access='read', max_tlp='GREEN'),
    )
    assert response.status_code == 200
    if format == 'md':
        code = [
            child.content
            for token in MarkdownIt().parse(response.text)
            for child in token.children or ()
            if child.type == 'code_inline'
        ]
        assert code.count(source) == 2
        content = MarkdownIt().render(response.text)
    else:
        content = '\n'.join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)
        assert content.replace('\n', '').count(source) == 2
    assert impostor not in content
    assert 'hxxps://www[.]cisa[.]gov/publisher_text' in content
    assert 'TLP:GREEN' in content
