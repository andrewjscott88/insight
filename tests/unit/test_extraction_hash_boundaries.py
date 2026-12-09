"""Hash boundaries and explicitly labelled continuation rows preserve source evidence."""

from __future__ import annotations

import pytest

from insight.extraction import canonical, extract

DIGEST = '9c8b7a6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b'


@pytest.mark.parametrize(
    'separator', ['\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad', '\u0301', 'é']
)
def test_hash_parts_inside_a_longer_unicode_token_are_not_md5(separator: str) -> None:
    """Regression: ASCII word boundaries accepted MD5 halves inside a longer interrupted hex token."""
    text = DIGEST[:32] + separator + DIGEST[32:]
    assert extract(text) == []


def test_explicit_sha256_table_continuation_is_one_digest() -> None:
    """Regression: SALT MERIDIAN's labelled SHA-256 row became two false MD5 indicators."""
    text = (
        'Source: hxxps://reports[.]example/test\n'
        f'| SHA-256 (wrapped) | {DIGEST[:32]} | continued on the next line |\n'
        f'| | {DIGEST[32:]} | (same hash, wrapped by the PDF export) |\n'
    )
    hashes = [mention for mention in extract(text) if mention.kind in {'md5', 'sha1', 'sha256', 'sha512'}]
    assert [(mention.kind, mention.value) for mention in hashes] == [('sha256', DIGEST)]
    (mention,) = hashes
    raw = text[mention.start : mention.end]
    assert raw.startswith(DIGEST[:32])
    assert raw.endswith(DIGEST[32:])
    assert raw in mention.evidence
    assert canonical('sha256', raw) == DIGEST


@pytest.mark.parametrize('length', [33, 39, 41, 63, 65, 96, 127, 129, 160, 200, 256])
def test_contiguous_long_hex_tokens_never_yield_shorter_hashes(length: int) -> None:
    """Regression: a digest must cover its whole token, never a 32-character substring."""
    assert extract('Digest: ' + 'a' * length) == []


def test_an_unlabelled_list_of_two_md5_hashes_stays_two_hashes() -> None:
    """Ambiguous adjacent MD5 values must not be silently joined into a different indicator."""
    text = DIGEST[:32] + '\n' + DIGEST[32:]
    assert [(m.kind, m.value) for m in extract(text)] == [('md5', DIGEST[:32]), ('md5', DIGEST[32:])]


@pytest.mark.parametrize(
    ('label', 'length', 'split'),
    [('MD5', 32, 16), ('SHA-1', 40, 20), ('SHA-256', 64, 32), ('SHA-512', 128, 64)],
)
@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_labelled_table_wrapping_requires_the_declared_hash_length(
    label: str, length: int, split: int, newline: str
) -> None:
    digest = ('0123456789abcdef' * 8)[:length]
    text = f'| {label} (wrapped) | {digest[:split]} | continuation |{newline}| | {digest[split:]} | end |'
    (mention,) = extract(text)
    assert (mention.kind, mention.value) == (label.replace('-', '').lower(), digest)
    assert canonical(mention.kind, text[mention.start : mention.end]) == digest


def test_malformed_labelled_continuation_does_not_invent_hash_fragments() -> None:
    """A declared SHA-256 with the wrong length is unknown, not two independent MD5 values."""
    text = f'| SHA-512 (wrapped) | {DIGEST[:32]} | continuation |\n| | {DIGEST[32:]} | end |'
    assert extract(text) == []


@pytest.mark.parametrize('label', ['SHA-256', 'MD5', 'Unspecified'])
def test_two_table_records_without_explicit_wrapping_remain_independent(label: str) -> None:
    text = f'| {label} | {DIGEST[:32]} | first |\n| MD5 | {DIGEST[32:]} | second |'
    assert [(m.kind, m.value) for m in extract(text)] == [('md5', DIGEST[:32]), ('md5', DIGEST[32:])]


def test_a_wrapped_hash_cannot_start_or_end_inside_a_unicode_token() -> None:
    """Regression: wrapping cannot erase evidence that a candidate is part of a longer token."""
    text = 'é' + DIGEST[:48] + '\n' + DIGEST[48:]
    assert extract(text) == []
