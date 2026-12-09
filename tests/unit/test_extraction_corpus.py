"""Every reviewed fixture has provenance, an explicit reuse basis and independent expected labels."""

from __future__ import annotations

from collections import Counter
from typing import cast, get_args

import pytest
from scripts.benchmark_extraction import CORPUS, evaluate, load_corpus

from insight.extraction import Kind, canonical, extract

DOCUMENTS = load_corpus(CORPUS)


@pytest.mark.parametrize('document', DOCUMENTS, ids=[str(d['id']) for d in DOCUMENTS])
def test_each_corpus_entry_matches_its_reviewed_labels(document: dict[str, object]) -> None:
    """Regression: exact per-entry labels prevent added easy cases from hiding an old extraction defect."""
    text = str(document['text'])
    expected = {tuple(pair) for pair in cast(list[list[str]], document['expected'])}
    mentions = extract(text)
    assert {(m.kind, m.value) for m in mentions} == expected
    for mention in mentions:
        raw = text[mention.start : mention.end]
        assert canonical(mention.kind, raw) == mention.value
        assert raw in mention.evidence


def test_corpus_provenance_and_coverage_are_complete() -> None:
    assert len(DOCUMENTS) >= 250
    assert len({d['id'] for d in DOCUMENTS}) == len(DOCUMENTS)
    assert len({d['text'] for d in DOCUMENTS}) == len(DOCUMENTS)
    assert {kind for d in DOCUMENTS for kind, _ in cast(list[list[str]], d['expected'])} == set(
        get_args(Kind)
    )
    assert Counter(d['cohort'] for d in DOCUMENTS)['original-39'] == 39
    for document in DOCUMENTS:
        source = cast(dict[str, object], document['source'])
        licence = cast(dict[str, object], document['licence'])
        assert str(source['url']).startswith('https://')
        assert source['author']
        assert source['type']
        assert licence['id'] in {'MIT', 'OGL-UK-3.0', 'CC0-1.0', 'LicenseRef-US-Government-Work'}
        assert str(licence['url']).startswith('https://')
        assert licence['attribution']
        assert str(document['labelling-notes']).strip()
        if source['type'] == 'pdf-excerpt':
            assert isinstance(source['page'], int)
            assert source['page'] > 0
        if licence['id'] == 'OGL-UK-3.0':
            assert 'ncsc.gov.uk/' in str(licence['terms_source'])


def test_original_39_entries_improve_without_dilution_from_the_expansion() -> None:
    original = [d for d in DOCUMENTS if d['cohort'] == 'original-39']
    result = evaluate(original)
    assert result.misses == []
    assert result.false_alarms == []
    assert all(values == {'precision': 1.0, 'recall': 1.0} for values in result.scores().values())
