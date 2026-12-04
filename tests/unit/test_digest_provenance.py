"""Source labels are not truth checks, and repeated origins cannot imply independent support."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from insight.digest_editorial import _stories, _threat_updates
from insight.digest_facts import _evidence
from insight.digest_provenance import (
    evidence_groups,
    is_news,
    priority_documents,
    report_groups,
    source_profile,
)
from insight.digest_types import Digest, DigestKev, DigestStory, DigestTheme, DigestVulnerabilityContext
from insight.services.brief import BriefDocument

from .test_digest_editorial import _compose, _data

NOW = datetime(2026, 12, 3, 12, tzinfo=UTC)
START = NOW - timedelta(days=1)


def _doc(key: str, source: str | None = None, *, title: str = '', url: str | None = None) -> BriefDocument:
    hosts = {
        'talos': 'blog.talosintelligence.com',
        'microsoft-ti': 'www.microsoft.com',
        'eset': 'www.welivesecurity.com',
        'securelist': 'securelist.com',
        'dfir-report': 'thedfirreport.com',
        'sans-isc': 'isc.sans.edu',
        'ncsc': 'www.ncsc.gov.uk',
    }
    if url is None:
        url = f'https://{hosts[source]}/{key}' if source in hosts else ''
    return BriefDocument(
        key,
        title or f'Synthetic distinct report {key}',
        'Synthetic publisher',
        source,
        (NOW - timedelta(hours=1)).isoformat(),
        '',
        '',
        url,
        'Researchers observed a malware intrusion in the investigated network.',
    )


def _empty_context() -> DigestVulnerabilityContext:
    return DigestVulnerabilityContext(known_exploited=0, new_kev=0, ransomware=0, summary=(), caveat='')


@pytest.mark.parametrize(
    ('key', 'kind', 'family'),
    [
        ('cisa-kev', 'Government advisory', 'CISA'),
        ('cisa-csaf', 'Government advisory', 'CISA'),
        ('ncsc', 'Government advisory', 'UK NCSC'),
        ('talos', 'Technical research', 'Cisco'),
        ('cisco-talos', 'Technical research', 'Cisco'),
        ('microsoft-ti', 'Technical research', 'Microsoft'),
        ('eset', 'Technical research', 'ESET'),
        ('welivesecurity', 'Technical research', 'ESET'),
        ('securelist', 'Technical research', 'Kaspersky'),
        ('dfir-report', 'Technical research', 'The DFIR Report'),
        ('sans-isc', 'Community analysis', 'SANS ISC'),
        ('the-record', 'News context', 'Recorded Future'),
    ],
)
def test_known_source_models_share_publisher_families(key: str, kind: str, family: str) -> None:
    profile = source_profile(_doc('one', key))
    assert (profile.source_kind, profile.publisher_family) == (kind, family)


@pytest.mark.parametrize('key', [None, 'operator:custom', 'unknown-feed'])
def test_unknown_sources_are_not_promoted_by_a_familiar_display_name(key: str | None) -> None:
    doc = replace(_doc('unknown', key), source_name='Microsoft Threat Intelligence')
    profile = source_profile(doc)
    assert profile.source_kind == 'Unclassified report'
    assert profile.publisher_family == ''


@pytest.mark.parametrize(
    'url',
    [
        'https://therecord.media/example',
        'https://www.therecord.media/example',
    ],
)
def test_imported_news_is_context_even_if_the_feed_key_claims_technical_research(url: str) -> None:
    assert is_news(_doc('news', 'talos', url=url))


def test_source_url_fallback_requires_a_known_host_and_news_names_only_demote() -> None:
    assert (
        source_profile(_doc('one', url='https://blog.talosintelligence.com/example')).publisher_family
        == 'Cisco'
    )
    assert (
        source_profile(_doc('two', url='https://microsoft.com.attacker.example/report')).publisher_family
        == ''
    )
    assert (
        source_profile(_doc('three', url='https://microsoft.com@attacker.example/report')).publisher_family
        == ''
    )
    assert is_news(replace(_doc('four'), source_name='The Record (Recorded Future News)'))


def test_known_non_news_models_precede_unknown_without_claiming_unknown_is_false() -> None:
    unknown, news, technical = _doc('unknown'), _doc('news', 'the-record'), _doc('technical', 'talos')
    assert priority_documents([unknown, news, technical]) == (technical, unknown)


def test_families_and_transitive_copies_cannot_be_counted_as_independent_origins() -> None:
    title = 'Synthetic credential theft campaign against remote access'
    docs = [
        _doc('a', 'cisa-kev', title='Synthetic distinct catalog entry A'),
        _doc('b', 'cisa-csaf', title=title),
        _doc('c', 'talos', title=title.upper() + '!'),
        _doc('d', 'microsoft-ti', title='Synthetic unrelated technical report D'),
    ]
    assert evidence_groups(docs) == (('a', 'b', 'c'), ('d',))
    assert evidence_groups(reversed(docs)) == evidence_groups(docs)
    # The catalog entry and advisory remain different reports even though they share an origin family.
    assert report_groups(docs) == (('a',), ('b', 'c'), ('d',))


def test_canonical_report_urls_group_reprints_but_generic_titles_do_not() -> None:
    first = _doc('a', url='https://www.publisher.example/report/?utm_source=rss#details')
    copied = _doc('b', url='http://publisher.example/report')
    assert evidence_groups([first, copied]) == (('a', 'b'),)
    assert evidence_groups([replace(first, source_url=''), replace(copied, source_url='')]) == (
        ('a',),
        ('b',),
    )
    generic = [
        replace(first, title='Security update', source_url=''),
        replace(copied, title='Security update', source_url=''),
    ]
    assert evidence_groups(generic) == (('a',), ('b',))


def test_shared_kev_catalog_url_is_not_a_report_identity_for_distinct_cves() -> None:
    url = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
    docs = [
        _doc('a', 'cisa-kev', title='CVE-2026-10001', url=url),
        _doc('b', 'cisa-kev', title='CVE-2026-20002', url=url),
    ]
    assert report_groups(docs) == (('a',), ('b',))
    assert evidence_groups(docs) == (('a', 'b'),)  # One publisher, still two different catalog records.


def test_direct_editorial_call_cannot_promote_news_even_through_theme_or_kev_evidence() -> None:
    news = _doc('news', 'the-record', title='Synthetic claim of exploitation by an actor')
    evidence = _evidence([news], START)
    theme = DigestTheme(
        key='ransomware',
        name='Ransomware',
        reports=50,
        sources=10,
        previous_reports=0,
        change='rising',
        evidence=evidence,
        publisher_families=10,
        evidence_groups=10,
    )
    context = _empty_context().model_copy(
        update={
            'kev_items': (
                DigestKev(
                    cve='CVE-2026-12345',
                    product='Synthetic product',
                    date_added='2026-12-03',
                    ransomware=True,
                    evidence=evidence,
                ),
            )
        }
    )
    assert _stories({'news': news}, (theme,), context, 'daily', START) == ()
    assert _threat_updates({'news': news}, (), START) == ()


def test_duplicate_reports_do_not_fill_priority_slots_but_different_reports_from_one_family_can() -> None:
    title = 'Synthetic observed intrusion using stolen access tokens'
    first = _doc('a', 'talos', title=title)
    copied = _doc('b', 'microsoft-ti', title=title)
    other = _doc('c', 'talos', title='Synthetic separate malware research on browser extensions')
    docs = {doc.id: doc for doc in (first, copied, other)}
    stories = _stories(docs, (), _empty_context(), 'daily', START)
    assert len(stories) == 2
    assert any('browser extensions' in story.title for story in stories)
    assert sum(title in story.title for story in stories) == 1
    assert all('reports:' in story.title for story in stories)


def test_unknown_volume_cannot_displace_a_known_technical_report() -> None:
    docs = [_doc(f'unknown-{index}') for index in range(20)] + [_doc('technical', 'talos')]
    result = _compose(_data(*docs))
    assert result.stories[0].key == 'report:technical'
    assert result.stories[0].claim_label == 'Publisher assessment · Independence unverified'
    assert len(result.stories) == 1
    assert result.primary_report_count == 1
    assert result.report_count == 21
    assert result.threat_updates == ()


def test_two_cisa_feeds_do_not_outweigh_a_theme_with_two_grouped_origins() -> None:
    first, second = _doc('cisa-a', 'cisa-kev'), _doc('cisa-b', 'cisa-csaf')
    third, fourth = _doc('cisco', 'talos'), _doc('microsoft', 'microsoft-ti')
    data = replace(
        _data(first, second, third, fourth),
        themes={
            'ransomware': {first.id, second.id},
            'credentials': {third.id, fourth.id},
        },
    )
    result = _compose(data)
    ransomware = next(theme for theme in result.themes if theme.key == 'ransomware')
    assert ransomware.sources == 2
    assert ransomware.publisher_families == 1
    assert ransomware.evidence_groups == 1
    assert result.stories[0].key == 'theme:credentials'
    assert 'priority-eligible reporting' in result.stories[0].selection_basis
    assert 'Independence is unverified' in result.stories[0].selection_basis


def test_new_snapshot_context_references_and_news_boundary_are_validated_without_breaking_archives() -> None:
    doc = _doc('news', 'the-record')
    base = _compose(_data(doc))
    assert base.evidence_policy == 'technical-stories-v1'
    assert base.stories == ()
    assert base.context_stories == ()
    assert base.threat_updates == ()
    assert Digest.model_validate_json(base.model_dump_json()) == base
    legacy = _compose(_data()).model_dump()
    for key in ('context_stories', 'threat_updates', 'source_mix', 'primary_report_count', 'evidence_policy'):
        del legacy[key]
    assert Digest.model_validate(legacy).evidence_policy == ''
    story = DigestStory(
        key='context', title='Synthetic context', body='', what_to_check='', evidence=_evidence([doc], START)
    )
    historical = Digest.model_validate(
        {
            **base.model_dump(),
            'evidence_policy': 'source-aware-v1',
            'context_stories': [story.model_dump()],
        }
    )
    assert historical.context_stories == (story,)
    with pytest.raises(ValidationError, match='contributing reports'):
        Digest.model_validate({**legacy, 'context_stories': [story.model_dump()]})
    with pytest.raises(ValidationError, match='News context cannot'):
        Digest.model_validate({**base.model_dump(), 'stories': [story.model_dump()]})


@pytest.mark.parametrize('corruption', ['count', 'share', 'duplicate'])
def test_source_aware_snapshots_reject_inconsistent_source_coverage(corruption: str) -> None:
    payload = _compose(_data(_doc('news', 'the-record'))).model_dump()
    mix = [dict(row) for row in payload['source_mix']]
    if corruption == 'count':
        mix[0]['reports'] = 2
    elif corruption == 'share':
        mix[0]['share'] = 0.5
    else:
        mix.append(dict(mix[0]))
    payload['source_mix'] = mix
    with pytest.raises(ValidationError, match=r'source (coverage|shares)'):
        Digest.model_validate(payload)
