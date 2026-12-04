"""Offline literal checks, not validation against an Elastic or Security Onion tenant."""

import re

import pytest

from insight.hunt_guide import GuideSection, HuntGuide, bounded, to_markdown
from insight.hunt_query_elastic import QUERY_PAIRS
from insight.hunt_query_text import QUERY_PAIRS as EXISTING_PAIRS


def _regexes(key: str, field: str) -> list[str]:
    text = QUERY_PAIRS[key][1].text
    return re.findall(re.escape(field) + r':/((?:\\.|[^/])*)/', text)


def test_examples_survive_full_guide_export_without_truncation() -> None:
    assert QUERY_PAIRS.keys() == EXISTING_PAIRS.keys()
    pairs = list(QUERY_PAIRS.values())
    sections = tuple(
        GuideSection(f'Check {index}', (), pairs[index] + pairs[index + 1])
        for index in range(0, len(pairs), 2)
    )
    guide = HuntGuide('actor', 'G0000', 'Example', 'Static examples', 'CLEAR', '', sections)
    assert bounded(guide) == guide
    markdown = to_markdown(guide)
    for pair in pairs:
        assert [query.language for query in pair] == ['elastic-eql', 'security-onion']
        for query in pair:
            assert query.text in markdown
            assert max(map(len, query.text.splitlines())) <= 100
        # Keep every OR branch under the category/type constraints. No regex pipe
        # can be mistaken for an OQL segment boundary by a search-bar parser.
        assert '\nAND (\n' in pair[1].text
        assert pair[1].text.endswith('\n)\n| sortby @timestamp')
        assert pair[1].text.count('|') == 1
        assert '(?i)' not in pair[1].text


@pytest.mark.parametrize(
    ('key', 'matches'),
    [
        (r'Software\Microsoft\Windows\CurrentVersion\Run', True),
        (r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', True),
        (r'S-1-5-21-123\software\microsoft\windows\currentversion\RUN', True),
        (r'Software\Microsoft\Windows\CurrentVersion\Run\Child', False),
        (r'Software\Microsoft\Windows\CurrentVersion\RunOnceEx', False),
        (r'Software\OtherVendor\Windows\CurrentVersion\Run', False),
        (r'Software\Microsoft\Other\CurrentVersion\Run', False),
        (r'Software\Microsoft\Windows\Other\Run', False),
        (r'Other\Microsoft\Windows\CurrentVersion\Run', False),
    ],
)
def test_run_key_literals_have_exact_key_boundaries(key: str, matches: bool) -> None:
    """Regression: a Run child key is not the Run value-setting location."""
    patterns = _regexes('run-key', 'registry.key')
    assert len(patterns) == 5
    assert all(re.fullmatch(pattern, key) is not None for pattern in patterns) is matches
    eql = QUERY_PAIRS['run-key'][0].text
    pattern = re.findall(r'"""(.*?)"""', eql)[0]
    assert (re.fullmatch(pattern, key, re.IGNORECASE) is not None) is matches


@pytest.mark.parametrize(
    ('key', 'matches'),
    [
        (r'SYSTEM\CurrentControlSet\Control\Lsa', True),
        (r'system\ControlSet001\control\LSA', True),
        (r'SYSTEM\CurrentControlSet\Control\Lsa\Child', False),
        (r'SOFTWARE\CurrentControlSet\Control\Lsa', False),
        (r'SYSTEM\CurrentControlSet\Control\LsaOther', False),
    ],
)
def test_password_filter_is_the_lsa_key(key: str, matches: bool) -> None:
    pattern = _regexes('password-filter', 'registry.key')[0]
    assert (re.fullmatch(pattern, key) is not None) is matches
    eql = QUERY_PAIRS['password-filter'][0].text
    assert 'registry.value : "Notification Packages"' in eql
    pattern = re.findall(r'"""(.*?)"""', eql)[0]
    assert (re.fullmatch(pattern, key, re.IGNORECASE) is not None) is matches


@pytest.mark.parametrize(
    ('command', 'matches'),
    [
        ('7z.exe a output.7z input.txt', True),
        ('  "C:\\Program Files\\7-Zip\\7z.exe" A output.7z input.txt', True),
        ('rar.exe x archive.rar a', False),
        ('7z.exe l a', False),
        ('7z.exe a-not-a-command output.7z', False),
        ('"C:\\a a folder\\7z.exe" x archive.7z', False),
    ],
)
def test_archive_command_is_the_first_argument(command: str, matches: bool) -> None:
    """Regression: a filename called a must not turn an extract command into archive creation."""
    eql = QUERY_PAIRS['archive-utility'][0].text
    pattern = re.findall(r'"""(.*?)"""', eql)[0]
    assert (re.fullmatch(pattern, command) is not None) is matches
    onion = QUERY_PAIRS['archive-utility'][1].text
    patterns = re.findall(r'process.command_line:\(/([^\n]+)/\n\s+OR /([^\n]+)/\)', onion)[0]
    assert any(re.fullmatch(item, command) is not None for item in patterns) is matches
