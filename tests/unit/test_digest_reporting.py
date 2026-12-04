"""Editorial angles use affirmative saved findings, never titles, copied prose or attribution guesses."""

from __future__ import annotations

from dataclasses import replace

import pytest
from pydantic import ValidationError

from insight.digest_eligibility import article_eligibility
from insight.digest_reporting import report_angles
from insight.digest_types import Digest

from .test_digest_editorial import CVE, _compose, _data, _doc


@pytest.mark.parametrize(
    ('summary', 'topic', 'check'),
    [
        (
            'Researchers observed attackers guessing SSH passwords for service accounts.',
            'Remote sign-in attacks',
            'failed and successful sign-ins',
        ),
        (
            'Researchers reconstructed an operation, tracing credential attacks against a test server.',
            'Account access attempts',
            'failed sign-ins',
        ),
        (
            "Researchers reconstructed attackers' attempts to exploit web applications.",
            'Web-facing services',
            'request and error logs',
        ),
        (
            'We break down the architecture of new plugins and previously undocumented malware loaders.',
            'Malware components',
            'loader from later files',
        ),
        (
            'The team investigated tampered Example installers that deployed backdoors.',
            'Software delivery',
            'installer child processes',
        ),
        (
            'Researchers observed attackers distributing malicious packages through a public registry.',
            'Software supply chain',
            'dependency and build records',
        ),
        (
            'Researchers observed phishing that delivered a new backdoor.',
            'Mail and social lures',
            'mail and web logs',
        ),
        (
            'Researchers observed attackers deploying malware on Linux servers.',
            'Linux systems',
            'service changes',
        ),
        (
            'Researchers observed an infostealer harvesting sign-in data.',
            'Passwords and sessions',
            'session logs',
        ),
    ],
)
def test_saved_technical_findings_choose_specific_reviewed_guidance(
    summary: str, topic: str, check: str
) -> None:
    """Regression: useful technical summaries must not collapse into generic publisher boilerplate."""
    doc = replace(_doc('technical'), summary=summary)
    result = _compose(_data(doc))
    story = result.stories[0]
    assert story.topic == topic
    assert check in story.what_to_check
    assert story.evidence_basis.startswith('Affirmative saved summary matches:')
    assert summary not in result.model_dump_json()
    assert story.why_matters.startswith('General context:')
    assert story.evidence[0].document_id == doc.id


@pytest.mark.parametrize(
    'summary',
    [
        'We did not reconstruct credential attacks by threat actors.',
        "We didn't reconstruct credential attacks by threat actors.",
        'We couldn’t confirm that attackers guessed SSH passwords.',
        'Researchers reconstructed a hypothetical credential attack by threat actors.',
        'We break down how malware might use loaders and plugins.',
        'We break down the architecture of plugins for a training exercise involving malware.',
        'We discuss the architecture of malware loaders.',
        'We break down the threat landscape.',
        'This post examines a proposed architecture for malware loaders.',
        'Researchers were unable to confirm whether attackers deployed backdoors.',
    ],
)
def test_new_verb_forms_do_not_promote_negation_speculation_or_vague_commentary(summary: str) -> None:
    doc = replace(_doc('uncertain'), summary=summary)
    assert not article_eligibility(doc).eligible
    assert report_angles(doc) == ()
    assert _compose(_data(doc)).stories == ()


def test_method_in_title_or_separate_unconfirmed_sentence_cannot_select_guidance() -> None:
    """Regression: a catchy title or adjacent speculation cannot become a reported method."""
    doc = replace(
        _doc('scope'),
        title='Synthetic Linux SSH credential theft',
        summary='Researchers observed malware. It might steal credentials on Linux over SSH.',
    )
    story = _compose(_data(doc)).stories[0]
    assert story.topic == 'Malware tradecraft'
    assert 'Linux' not in story.body
    assert 'SSH' not in story.what_to_check
    assert 'credential theft' not in story.evidence_basis


def test_affirmative_finding_does_not_launder_a_negated_method_clause() -> None:
    doc = replace(
        _doc('negative'),
        summary='Researchers observed a backdoor but did not find credential theft or SSH password guessing.',
    )
    assert report_angles(doc) == ()


def test_ssh_password_mention_without_guessing_is_not_a_password_guessing_claim() -> None:
    """Regression: a technical finding about SSH passwords must not invent the attack method."""
    doc = replace(_doc('ssh'), summary='Researchers observed malware reading stored SSH passwords.')
    assert all(angle.key != 'remote-login' for angle in report_angles(doc))
    assert 'SSH password guessing' not in _compose(_data(doc)).stories[0].body


def test_distinct_topics_and_outlets_fill_up_to_five_cards_without_repeating_reports() -> None:
    """Regression: high-volume broad themes must not swallow specific, varied technical reports."""
    summaries = (
        'Researchers observed attackers guessing SSH passwords.',
        'Researchers observed phishing delivering a backdoor.',
        'Researchers found malicious packages used by attackers.',
        'Researchers observed attackers deploying malware on Linux.',
        'Researchers observed an infostealer collecting sign-in data.',
        'Researchers observed additional phishing delivering a backdoor.',
    )
    docs = tuple(
        replace(_doc(str(i), source='B' if i % 2 else 'A'), summary=text) for i, text in enumerate(summaries)
    )
    result = _compose(replace(_data(*docs), themes={'ransomware': {doc.id for doc in docs}}))
    assert result.evidence_policy == 'technical-stories-v1'
    assert 3 <= len(result.stories) <= 5
    assert result.threat_updates == ()
    refs = [e.document_id for story in result.stories for e in story.evidence]
    assert len(refs) == len(set(refs))
    assert _compose(replace(_data(*docs), documents=tuple(reversed(docs)))) == _compose(_data(*docs))
    individual = _compose(_data(*docs))
    assert len(individual.stories) == 5
    assert len({story.topic for story in individual.stories}) == 5


def test_small_worthy_window_has_no_filler_and_keeps_known_exploitation_separate() -> None:
    from insight.services.brief import BriefKev

    doc = replace(_doc('specific'), summary='Researchers observed phishing delivering a backdoor.')
    data = replace(
        _data(doc),
        mentions={CVE: {doc.id}},
        kev=(BriefKev(CVE, 'Synthetic', 'Gateway', '2026-12-03', '', ''),),
    )
    result = _compose(data)
    assert len(result.stories) == 1
    assert result.stories[0].topic == 'Mail and social lures'
    assert result.vulnerabilities.known_exploited == 1
    assert 'known exploitation' not in result.stories[0].body


def test_legacy_story_snapshots_keep_default_fields_and_new_policy_rejects_duplicate_evidence() -> None:
    result = _compose(_data(_doc('one'), _doc('two')))
    legacy = result.model_dump()
    legacy['evidence_policy'] = 'threat-updates-v1'
    for story in legacy['stories']:
        story.pop('topic')
        story.pop('evidence_basis')
    archived = Digest.model_validate(legacy)
    assert archived.stories[0].topic == ''
    assert archived.stories[0].evidence_basis == ''
    changed = result.model_dump()
    changed['stories'][1]['evidence'] = changed['stories'][0]['evidence']
    with pytest.raises(ValidationError, match='distinct report evidence'):
        Digest.model_validate(changed)


@pytest.mark.parametrize('corruption', ['topic', 'basis', 'updates'])
def test_new_story_policy_rejects_missing_basis_or_a_second_story_list(corruption: str) -> None:
    payload = _compose(_data(_doc('one'))).model_dump()
    if corruption == 'updates':
        payload['threat_updates'] = [dict(payload['stories'][0], key='extra')]
    else:
        payload['stories'][0]['topic' if corruption == 'topic' else 'evidence_basis'] = ''
    with pytest.raises(ValidationError):
        Digest.model_validate(payload)
