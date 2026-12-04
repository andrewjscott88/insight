"""Editorial regressions for dated reporting, quiet windows and evidence-based priorities."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from insight.digest import compose
from insight.digest_facts import DigestData
from insight.digest_types import Cadence, Digest
from insight.services.brief import KEV_SOURCE, BriefDocument, BriefKev

NOW = datetime(2026, 12, 3, 12, tzinfo=UTC)
CVE = 'CVE-2026-12345'


def _doc(
    key: str,
    age: float = 0.1,
    *,
    source: str = '',
    released: str = '',
    catalog: str = '',
) -> BriefDocument:
    feed, host = {'B': ('eset', 'www.welivesecurity.com'), 'C': ('microsoft-ti', 'www.microsoft.com')}.get(
        source, ('talos', 'blog.talosintelligence.com')
    )
    return BriefDocument(
        key,
        'Synthetic advisory ' + key,
        source or 'Source ' + key,
        KEV_SOURCE if catalog else 'cisa-csaf' if released else feed,
        (NOW - timedelta(days=age)).isoformat(),
        catalog,
        f'Released {released}.' if released else '',
        '' if catalog or released else f'https://{host}/research/{key}',
        'Researchers observed attackers deploying Example malware in a targeted campaign.',
    )


def _data(*docs: BriefDocument) -> DigestData:
    return DigestData(
        tuple(docs),
        {doc.id: 'CLEAR' for doc in docs},
        {},
        {},
        (),
        {},
        (),
        (NOW - timedelta(days=50)).isoformat(),
    )


def _compose(data: DigestData, cadence: Cadence = 'daily') -> Digest:
    return compose(
        data,
        cadence=cadence,
        start=NOW - timedelta(days=1 if cadence == 'daily' else 7),
        end=NOW,
        as_of=NOW,
    )


def test_unclassified_reporting_has_a_concrete_evidence_linked_priority() -> None:
    """Regression: a report outside the fixed theme vocabulary must not produce an empty or vague digest."""
    result = _compose(_data(_doc('advisory')))
    story = result.stories[0]
    assert story.title == 'Cisco reports: Synthetic advisory advisory'
    assert story.key == 'report:advisory'
    assert story.why_matters
    assert story.what_to_check
    assert story.evidence[0].document_id == 'advisory'
    assert story.evidence[0].published_on is None
    assert story.evidence[0].timing == 'date-unknown'
    assert result.publication_date_unknown_count == 1
    assert 'no clear focus' not in result.model_dump_json().lower()
    assert all('EPSS' not in line and 'freshness' not in line for line in result.summary)


def test_multiple_theme_reports_from_one_source_keep_singular_source_wording() -> None:
    """Regression: two reports from the same outlet must say '1 source', including the theme headline."""
    from insight.digest_editorial import _theme_story

    data = replace(
        _data(_doc('a', source='One outlet'), _doc('b', source='One outlet')),
        themes={'ransomware': {'a', 'b'}},
    )
    result = _compose(data)
    story = _theme_story(result.themes[0], 'daily', 'Limited evidence')
    assert story.title == 'Ransomware: 2 reports from 1 source'
    assert story.body.startswith('2 reports from 1 source mention ransomware.')
    assert all(item.key.startswith('report:') for item in result.stories)


@pytest.mark.parametrize(
    ('vendor', 'product', 'expected'),
    [
        ('Acronis', 'Acronis Backup', 'Acronis Backup'),
        (' Acronis ', '  ACRONIS   Backup ', 'ACRONIS Backup'),
        ('Acronis', 'Acronis', 'Acronis'),
        ('Microsoft', 'Defender', 'Microsoft Defender'),
        ('Acme', 'AcmeCloud Gateway', 'Acme AcmeCloud Gateway'),
        ('', 'Backup', 'Backup'),
        ('Acronis', '', 'Acronis'),
        ('', '', 'Unknown product'),
    ],
)
def test_digest_product_label_avoids_repeating_a_complete_vendor_name(
    vendor: str, product: str, expected: str
) -> None:
    """Regression: vendor-prefixed catalog products render once without conflating mere name prefixes."""
    data = replace(
        _data(_doc('report')),
        mentions={CVE: {'report'}},
        kev=(BriefKev(CVE, vendor, product, '2026-12-03', '', ''),),
    )
    result = _compose(data)
    assert result.vulnerabilities.kev_items[0].product == expected
    assert result.stories[0].title == f'{CVE}: known exploitation affecting {expected}'
    assert f'Linked reporting names {expected}.' in result.stories[0].body


def test_report_fallback_covers_distinct_sources_and_prefers_linked_cves() -> None:
    """Regression: one busy outlet cannot occupy every fallback slot while other sources have evidence."""
    docs = (
        _doc('new-a', 0.01, source='A'),
        _doc('new-a-2', 0.02, source='A'),
        _doc('new-a-3', 0.03, source='A'),
        _doc('b', 0.3, source='B'),
        _doc('cve-c', 0.6, source='C'),
    )
    data = replace(_data(*docs), mentions={CVE: {'cve-c'}})
    result = _compose(data)
    assert [story.key for story in result.stories[:3]] == ['report:cve-c', 'report:new-a', 'report:b']
    assert len(result.stories) == 5
    assert {story.evidence[0].source_name for story in result.stories} == {'A', 'B', 'C'}
    assert _compose(replace(data, documents=tuple(reversed(docs)))) == result


def test_quiet_day_revisits_dated_watch_without_calling_it_new_reporting() -> None:
    """Regression: no current reports is a continuing watch, with older sources retained for visibility."""
    data = replace(
        _data(_doc('watch', 2), _doc('expired', 8)),
        labels={'watch': 'AMBER', 'expired': 'CLEAR'},
    )
    result = _compose(data)
    assert result.report_count == result.source_count == 0
    assert result.continuing_report_count == 1
    assert result.headline == 'Continuing watch: Cisco reports: Synthetic advisory watch'
    assert result.stories[0].timing == 'continuing'
    assert result.stories[0].evidence[0].timing == 'continuing'
    assert result.stories[0].evidence[0].collected_at.startswith('2026-12-01')
    assert 'not new reporting' in result.stories[0].body
    assert result.source_ids == ('watch',)
    assert result.tlp == 'AMBER'
    assert result.vulnerability_scope == 'continuing'


def test_no_saved_evidence_gives_an_honest_useful_empty_state() -> None:
    result = _compose(_data())
    assert result.stories == ()
    assert result.source_ids == ()
    assert result.continuing_report_count == result.report_count == 0
    assert result.summary[0] == 'There is no eligible reporting in this window or the seven-day watch.'
    assert 'intelligence requirements' in result.summary[1]
    assert 'no clear focus' not in result.headline.lower()
    assert 'unknown' in result.coverage_summary


def test_known_old_date_is_catchup_not_current_even_when_received_today() -> None:
    """Regression: a collection catch-up must not masquerade as a day of new publisher reporting."""
    data = _data(_doc('late', released='2026-11-30'))
    daily, weekly = _compose(data), _compose(data, 'weekly')
    assert daily.report_count == 0
    assert daily.catchup_report_count == daily.continuing_report_count == 1
    assert daily.stories[0].timing == 'continuing'
    assert daily.stories[0].evidence[0].published_on == '2026-11-30'
    assert weekly.report_count == 1
    assert weekly.catchup_report_count == weekly.continuing_report_count == 0
    assert weekly.stories[0].timing == 'current'
    assert weekly.stories[0].evidence[0].timing == 'dated-in-window'
    assert daily.source_ids == weekly.source_ids == ('late',)


def test_current_source_date_can_make_an_older_received_report_eligible() -> None:
    """Regression: previously future publication metadata becomes eligible without rewriting received time."""
    data = _data(_doc('now-published', 3, released='2026-12-03'), _doc('unknown-old', 3))
    result = _compose(data)
    assert result.report_count == 1
    assert result.stories[0].evidence[0].document_id == 'now-published'
    assert result.stories[0].evidence[0].collected_at == (NOW - timedelta(days=3)).isoformat()
    assert result.publication_date_unknown_count == 0


@pytest.mark.parametrize(
    'line',
    [
        'Released 2026-12-04.',
        'Released 2026-13-01.',
        'Released 2026-12-03.\nReleased 2026-12-02.',
        'Released 2026-12-03; current version broken (not-a-date).',
    ],
)
def test_invalid_or_future_trusted_metadata_never_falls_back_to_today(line: str) -> None:
    """Regression: malformed trusted dates must not be relabelled as current collection-time reports."""
    doc = replace(_doc('excluded', released='2026-12-03'), body=line)
    result = _compose(_data(doc))
    assert result.report_count == result.continuing_report_count == 0
    assert result.source_ids == ()
    assert result.stories == ()


def test_arbitrary_report_text_and_titles_are_not_trusted_publication_metadata() -> None:
    doc = replace(
        _doc('unknown'),
        title='Synthetic 2026-12-04 report',
        body='Released 2026-12-04.',
        published='2026-12-04',
    )
    result = _compose(_data(doc))
    assert result.report_count == result.publication_date_unknown_count == 1
    assert result.stories[0].evidence[0].published_on is None
    assert result.stories[0].evidence[0].catalog_added_on is None


def test_catalog_addition_and_publication_dates_keep_distinct_labels() -> None:
    result = _compose(_data(_doc('catalog', catalog='2026-12-03'), _doc('advisory', released='2026-12-03')))
    evidence = {story.evidence[0].document_id: story.evidence[0] for story in result.stories}
    assert evidence['catalog'].published_on is None
    assert evidence['catalog'].catalog_added_on == '2026-12-03'
    assert evidence['advisory'].published_on == '2026-12-03'
    assert evidence['advisory'].catalog_added_on is None
    assert any('day-level precision' in note for note in result.coverage)


def test_since_last_count_spans_the_whole_interval_without_expanding_current_or_baseline() -> None:
    """Regression: since-last collection counts can exceed the display window without distorting trends."""
    current, baseline, since, before = (
        _doc('current'),
        _doc('baseline', 3),
        _doc('since', 10),
        _doc('old', 15),
    )
    data = replace(
        _data(current, baseline, since, before),
        themes={'credentials': {'current', 'baseline', 'since', 'old'}},
        previous_cutoff=(NOW - timedelta(days=12)).isoformat(),
        labels={'current': 'CLEAR', 'baseline': 'CLEAR', 'since': 'AMBER', 'old': 'CLEAR'},
    )
    result = _compose(data)
    assert result.report_count == 1
    assert result.since_last_count == 3
    assert result.since_last_at == data.previous_cutoff
    assert result.themes[0].usual_per_period == 0.25
    assert result.source_ids == ('baseline', 'current', 'since')
    assert result.tlp == 'AMBER'
    assert _compose(replace(data, truncated=True)).since_last_count is None
    assert _compose(replace(data, previous_cutoff=None)).since_last_count is None


def test_context_catchup_references_affect_tlp_even_when_they_are_not_priorities() -> None:
    data = replace(
        _data(_doc('current'), _doc('catchup', released='2020-01-01')),
        labels={'current': 'CLEAR', 'catchup': 'AMBER+STRICT'},
    )
    result = _compose(data)
    assert result.report_count == result.catchup_report_count == 1
    assert result.continuing_report_count == 0
    assert result.stories[0].evidence[0].document_id == 'current'
    assert result.source_ids == ('catchup', 'current')
    assert result.tlp == 'AMBER+STRICT'


def test_supported_recent_exploitation_can_lead_a_broad_theme() -> None:
    docs = tuple(_doc(str(index), source='B' if index % 2 else 'A') for index in range(5))
    data = replace(
        _data(*docs),
        themes={'credentials': {doc.id for doc in docs[2:]}},
        mentions={CVE: {'0', '1'}},
        kev=(BriefKev(CVE, 'Synthetic', 'Gateway', '2026-12-03', '', ''),),
        first_received='',
    )
    result = _compose(data)
    assert result.stories[0].key == 'known-exploitation'
    assert CVE in result.headline
    assert {item.document_id for item in result.stories[0].evidence} == {'0', '1'}
    assert result.stories[1].key == 'theme:credentials'
    assert result.vulnerabilities.missing_scores == 1
    assert all('EPSS' not in line for line in result.summary)


def test_unlinked_catalog_entry_is_context_not_a_report_backed_hero() -> None:
    data = replace(
        _data(_doc('report')),
        kev=(BriefKev(CVE, 'Synthetic', 'Gateway', '2026-12-03', '', ''),),
    )
    result = _compose(data)
    assert result.stories[0].key == 'report:report'
    assert result.vulnerabilities.known_exploited == 1
    assert result.vulnerabilities.kev_items[0].evidence == ()


def test_collection_health_is_based_on_check_history_and_stays_supporting_context() -> None:
    data = replace(
        _data(_doc('report')),
        source_checks=(
            (
                'a',
                'A',
                (NOW - timedelta(hours=2)).isoformat(),
                'success',
                (NOW - timedelta(hours=2)).isoformat(),
            ),
            (
                'b',
                'B',
                (NOW - timedelta(hours=1)).isoformat(),
                'failed',
                (NOW - timedelta(days=2)).isoformat(),
            ),
            ('c', 'C', '', '', ''),
        ),
    )
    result = _compose(data)
    assert result.coverage_summary.startswith('1 of 3 sources checked successfully')
    assert '1 latest check failed' in result.coverage_summary
    assert '1 source has no recent success' in result.coverage_summary
    assert result.stories[0].key == 'report:report'


def test_additive_editorial_fields_do_not_break_older_immutable_snapshots() -> None:
    """Regression: saved insight-digest-1 editions from before editorial metadata remain readable."""
    value = _compose(_data(_doc('report'))).model_dump(mode='json')
    for field in (
        'since_last_count',
        'since_last_at',
        'continuing_report_count',
        'publication_date_unknown_count',
        'catchup_report_count',
        'coverage_summary',
        'vulnerability_scope',
    ):
        value.pop(field)
    for story in value['stories']:
        story.pop('why_matters')
        story.pop('timing')
        for evidence in story['evidence']:
            evidence.pop('catalog_added_on')
            evidence.pop('timing')
    restored = Digest.model_validate(value)
    assert restored.since_last_count is None
    assert restored.stories[0].why_matters == ''
    assert restored.stories[0].timing == 'current'
    assert restored.stories[0].evidence[0].catalog_added_on is None
