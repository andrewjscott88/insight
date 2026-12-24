"""Saved article evidence, rather than a publisher's name, controls technical-update eligibility."""

from __future__ import annotations

from dataclasses import replace

import pytest
from pydantic import ValidationError

from insight.digest_eligibility import ArticleEligibility, article_eligibility, eligible_documents
from insight.digest_types import Digest, DigestEvidence, DigestStory, DigestVulnerabilityContext
from insight.services.brief import BriefDocument


def _doc(
    *, summary: str = 'Researchers identified a new malware variant used in an intrusion.'
) -> BriefDocument:
    return BriefDocument(
        'report',
        'Synthetic threat research',
        'Cisco Talos',
        'talos',
        '2026-12-03T12:00:00+00:00',
        '',
        '',
        'https://blog.talosintelligence.com/synthetic-research/',
        summary,
    )


@pytest.mark.parametrize(
    'summary',
    [
        'Researchers identified a new malware variant used in an intrusion.',
        'A financially motivated threat actor began targeting banks using a new offensive framework.',
        'The framework has been abused by threat actors to accelerate credential attacks.',
        'We investigated an intrusion and found a backdoor on the affected hosts.',
        'Analysts observed a phishing campaign delivering a remote access trojan.',
        'Learn how automated attacks accelerated server intrusions, and how defenders can contain them.',
        'Bots that guess SSH passwords have been trying unfamiliar usernames more often than before.',
        'This research compares tradecraft with current attack activity seen in the wild.',
        'The attackers are deploying a new backdoor against cloud hosts.',
        'Researchers did confirm that attackers deployed malware.',
        'Researchers confirmed that malware was found on the affected hosts.',
    ],
)
def test_concrete_reported_findings_are_eligible(summary: str) -> None:
    assert article_eligibility(_doc(summary=summary)) == ArticleEligibility(True, 'technical-observation')


def test_specific_released_vulnerability_advisory_is_eligible_without_claiming_exploitation() -> None:
    doc = _doc(summary='The vendor released a security advisory for CVE-2026-12345 and patched the flaw.')
    assert article_eligibility(doc) == ArticleEligibility(True, 'vulnerability-advisory')


@pytest.mark.parametrize('source', ['cisa-kev', 'cisa-csaf'])
def test_structured_cisa_identity_does_not_require_rss_metadata(source: str) -> None:
    doc = replace(_doc(summary=''), source_key=source, source_url='')
    assert article_eligibility(doc) == ArticleEligibility(True, 'structured-advisory')


@pytest.mark.parametrize(
    'url',
    [
        'https://talosintelligence.com.attacker.example/report',
        'https://talosintelligence.com@attacker.example/report',
        'https://user@talosintelligence.com/report',
        'https://microsoft.com/report',
        'https://talosintelligence.com:8443/report',
        'https://[broken/report',
        'http://talosintelligence.com/report',
        '',
    ],
)
def test_feed_key_cannot_promote_a_missing_mismatched_or_spoofed_url(url: str) -> None:
    assert article_eligibility(replace(_doc(), source_url=url)).reason == 'untrusted-source'


@pytest.mark.parametrize('key', [None, 'operator:custom', 'unknown', 'alienvault-otx'])
def test_official_host_alone_does_not_promote_an_unknown_feed(key: str | None) -> None:
    assert article_eligibility(replace(_doc(), source_key=key)).reason == 'untrusted-source'


@pytest.mark.parametrize(
    ('key', 'url'),
    [
        ('microsoft-ti', 'https://www.microsoft.com/security/report'),
        ('eset', 'https://www.welivesecurity.com/report'),
        ('eset', 'https://www.eset.com/blog/en/research/report/'),
        ('securelist', 'https://securelist.com/report'),
        ('dfir-report', 'https://thedfirreport.com/report'),
        ('sans-isc', 'https://isc.sans.edu/diary/report'),
        ('ncsc', 'https://www.ncsc.gov.uk/report'),
        ('cisco_talos', 'https://blog.talosintelligence.com:443/report'),
    ],
)
def test_configured_technical_feeds_need_their_own_official_host(key: str, url: str) -> None:
    assert article_eligibility(replace(_doc(), source_key=key, source_url=url)).eligible


@pytest.mark.parametrize(
    'genre',
    [
        'newsletter',
        'Threat Source',
        'podcast',
        'Stormcast',
        'interview',
        'opinion',
        'commentary',
        'editorial',
        'round-up',
        'webinar',
        'predictions',
        'press release',
        'sponsored',
    ],
)
def test_explicit_non_article_genres_override_technical_keywords(genre: str) -> None:
    doc = _doc(summary=f'This {genre} discusses findings. Researchers observed a malware intrusion.')
    assert article_eligibility(doc) == ArticleEligibility(False, 'excluded-genre')


def test_genre_exclusion_also_checks_title_and_decoded_url() -> None:
    assert article_eligibility(replace(_doc(), title='A security podcast')).reason == 'excluded-genre'
    doc = replace(_doc(), source_url='https://blog.talosintelligence.com/%6Fpinion/report')
    assert article_eligibility(doc).reason == 'excluded-genre'


@pytest.mark.parametrize(
    'summary',
    [
        '',
        'The guest recalls early help-desk work, correlating logs, and finding a career in security.',
        'AI frameworks can automate reconnaissance and accelerate intrusions when misused.',
        'Analysts may have observed malware in an exercise.',
        'Researchers did not identify malware in the reviewed incident.',
        'Researchers found no evidence of a malware intrusion.',
        'CVE-2026-12345 raises questions about software security.',
        'We discuss the future of ransomware and defenses.',
        'A reader spotted an interesting tool that does more than simply obfuscate code.',
        'The report covers quarterly exploit statistics. It describes vulnerabilities observed this quarter.',
        'AI attacks could accelerate intrusions, and how defenders can contain them is discussed.',
        'Bots may have been trying SSH passwords but this has not been confirmed.',
        'Researchers found no malware, and how defenders can check hosts is explained.',
        'We did not observe an intrusion, and how defenders can watch for one is discussed.',
        'Researchers reportedly observed malware in the affected network.',
    ],
)
def test_ambiguous_biographical_hypothetical_and_missing_summaries_are_omitted(summary: str) -> None:
    """Regression: technical-feed membership used to promote a biographical anecdote into a priority."""
    assert article_eligibility(_doc(summary=summary)) == ArticleEligibility(False, 'insufficient-evidence')


def test_title_repetition_body_and_publisher_footer_cannot_supply_missing_summary_evidence() -> None:
    title = 'Researchers identified a new malware variant'
    for summary in (title, title + '\n\n', f'The post {title} appeared first on the research blog.'):
        doc = replace(_doc(summary=summary), title=title, body='We observed a phishing intrusion.')
        assert article_eligibility(doc).reason == 'insufficient-evidence'


@pytest.mark.parametrize(
    'summary',
    [
        'We cannot confirm that attackers deployed malware.',
        'We CANNOT confirm whether malware was found.',
        "Researchers didn't confirm that malware was found.",
        'Researchers didn’t confirm that malware was found.',
        "It isn't confirmed whether attackers deployed the malware.",
        'Researchers couldn’t confirm that attackers deployed malware.',
        'Researchers weren’t able to confirm that malware was found.',
        "We didn't observe an intrusion, and how defenders can check hosts is explained.",
    ],
)
def test_negative_contractions_and_cannot_do_not_become_positive_findings(summary: str) -> None:
    """Regression: whole-word can omitted cannot and contracted negations around technical findings."""
    assert article_eligibility(_doc(summary=summary)) == ArticleEligibility(False, 'insufficient-evidence')


def test_summary_is_bounded_and_guidance_framing_does_not_hide_a_concrete_finding() -> None:
    assert not article_eligibility(_doc(summary='x' * 1_001 + ' We found malware.')).eligible
    doc = replace(_doc(), title='What defenders need to know about a new malware framework')
    assert article_eligibility(doc).eligible


def test_news_cannot_be_promoted_by_copied_technical_metadata_and_order_is_preserved() -> None:
    first = _doc()
    news = replace(first, id='news', source_url='https://therecord.media/report')
    second = replace(first, id='second')
    assert article_eligibility(news).reason == 'excluded-genre'
    assert eligible_documents([second, news, _doc(summary=''), first]) == (second, first)


def _story(key: str, identifier: str) -> DigestStory:
    return DigestStory(
        key=key,
        title='Publisher reports a finding',
        body='',
        what_to_check='',
        evidence=(
            DigestEvidence(
                document_id=identifier,
                title='A report',
                source_name='Cisco Talos',
                collected_at='2026-12-03T12:00:00+00:00',
                source_kind='Technical research',
                publisher_family='Cisco',
            ),
        ),
    )


def _snapshot() -> Digest:
    return Digest(
        cadence='daily',
        window_start='2026-12-03T00:00:00+00:00',
        window_end='2026-12-04T00:00:00+00:00',
        as_of='2026-12-04T00:00:00+00:00',
        headline='Daily review',
        summary=(),
        decision_question='',
        stories=(_story('priority', 'first'),),
        themes=(),
        vulnerabilities=DigestVulnerabilityContext(
            known_exploited=0, new_kev=0, ransomware=0, summary=(), caveat=''
        ),
        coverage=(),
        report_count=2,
        source_count=1,
        tlp='CLEAR',
        truncated=False,
        source_ids=('first', 'second'),
        threat_updates=(_story('update', 'second'),),
        source_mix=(
            {'publisher_family': 'Cisco', 'source_kind': 'Technical research', 'reports': 2, 'share': 1.0},
        ),
        primary_report_count=2,
        evidence_policy='threat-updates-v1',
    )


def test_updates_roundtrip_and_legacy_defaults_remain_readable() -> None:
    snapshot = _snapshot()
    assert Digest.model_validate_json(snapshot.model_dump_json()) == snapshot
    legacy = snapshot.model_dump()
    del legacy['threat_updates']
    legacy['evidence_policy'] = 'source-aware-v1'
    legacy['context_stories'] = [legacy['stories'][0]]
    assert Digest.model_validate(legacy).threat_updates == ()


@pytest.mark.parametrize(
    'corruption',
    [
        'reference',
        'missing-evidence',
        'duplicate-key',
        'priority-overlap',
        'update-overlap',
        'continuing-story',
        'continuing-evidence',
        'news',
        'context',
        'count',
        'share',
    ],
)
def test_new_snapshot_rejects_update_and_source_coverage_corruption(corruption: str) -> None:
    payload = _snapshot().model_dump()
    update = payload['threat_updates'][0]
    if corruption == 'reference':
        update['evidence'][0]['document_id'] = 'missing'
    elif corruption == 'missing-evidence':
        update['evidence'] = ()
    elif corruption == 'duplicate-key':
        update['key'] = 'priority'
    elif corruption == 'priority-overlap':
        update['evidence'][0]['document_id'] = 'first'
    elif corruption == 'update-overlap':
        payload['threat_updates'] = [update, {**update, 'key': 'another'}]
    elif corruption == 'continuing-story':
        update['timing'] = 'continuing'
    elif corruption == 'continuing-evidence':
        update['evidence'][0]['timing'] = 'continuing'
    elif corruption == 'news':
        update['evidence'][0]['source_kind'] = 'News context'
    elif corruption == 'context':
        payload['context_stories'] = [update]
    elif corruption == 'count':
        payload['source_mix'][0]['reports'] = 3
    else:
        payload['source_mix'][0]['share'] = 0.5
    with pytest.raises(ValidationError):
        Digest.model_validate(payload)
