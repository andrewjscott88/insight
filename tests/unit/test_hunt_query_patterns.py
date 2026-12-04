"""Offline checks for the literal regex layers in the reviewed examples, not a SIEM emulator."""

import re

import pytest

from insight.hunt_query_text import QUERY_PAIRS


def _spl_patterns(key: str, field: str) -> list[str]:
    text = QUERY_PAIRS[key][1].text
    literals = re.findall(r'match\(' + field + r',\s*"((?:\\.|[^"\\])*)"\)', text)
    # SPL string parsing consumes one escape layer before the regex engine sees it.
    return [re.sub(r'\\(.)', r'\1', literal) for literal in literals]


@pytest.mark.parametrize(
    ('path', 'expected'),
    [
        (r'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run', True),
        (r'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce\Updater', True),
        (r'HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', True),
        (r'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\Child\Updater', False),
        (r'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnceEx', False),
        (r'HKEY_CURRENT_USER\Other\Microsoft\Windows\CurrentVersion\Run', False),
    ],
)
def test_run_key_spl_accepts_a_value_but_not_a_deeper_subkey(path: str, expected: bool) -> None:
    """Regression: the old suffix matched arbitrary descendants below Run and RunOnce keys."""
    patterns = _spl_patterns('run-key', 'registry_path')
    assert len(patterns) == 2
    assert all(re.search(pattern, path) is not None for pattern in patterns) is expected


@pytest.mark.parametrize(
    ('tail', 'expected'),
    [
        (r'Lsa', True),
        (r'Lsa\Notification Packages', True),
        (r'Lsa\Child\Notification Packages', False),
        (r'LsaOther', False),
    ],
)
def test_password_filter_path_is_the_exact_key_or_value(tail: str, expected: bool) -> None:
    """Regression: a password-filter candidate must not match a child key just named like LSA."""
    path = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\' + tail
    patterns = _spl_patterns('password-filter', 'registry_path')
    assert len(patterns) == 2
    assert all(re.search(pattern, path) is not None for pattern in patterns) is expected


@pytest.mark.parametrize(
    ('command', 'expected'),
    [
        ('7z.exe a archive.7z files', True),
        ('  "C:\\Program Files\\7-Zip\\7z.exe" a archive.7z files', True),
        ('7z.exe x archive.7z', False),
        ('7z.exe arbitrary', False),
        ('7z.exe -psecret a archive.7z files', False),
        ('"C:\\a a folder\\7z.exe" x archive.7z', False),
    ],
)
def test_archive_command_regex_layers_agree(command: str, expected: bool) -> None:
    """Regression: quoted paths and leading spaces must survive KQL/SPL escaping unchanged."""
    kql = QUERY_PAIRS['archive-utility'][0].text
    literal = re.search(r'matches regex @"((?:""|[^"])*)"', kql)
    assert literal is not None
    patterns = [literal[1].replace('""', '"'), *_spl_patterns('archive-utility', 'process')]
    assert len(patterns) == 2
    assert [re.search(pattern, command) is not None for pattern in patterns] == [expected, expected]
