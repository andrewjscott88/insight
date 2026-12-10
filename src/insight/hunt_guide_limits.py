"""Shared evidence limits and conditional setup notes; no evidence inference or query execution."""

from __future__ import annotations

from .hunt_guide import GuideSection

_SUPPORT = {
    'actor': 'Catalog history and analyst-linked report tags support choosing behaviours to check; '
    'the order is a starting point, not a risk score.',
    'theme': 'Matching report words and technique tags support choosing checks for this threat type.',
    'software': 'Catalog methods and analyst-linked reports support choosing checks for this software.',
    'document': 'The saved report and its tags support planning checks; a risk bulletin does not establish '
    'an attack or tie a flaw to a specific method.',
    'cve': 'Saved flaw facts support checking affected systems; public code, a patch or a missing catalog '
    'claim does not settle whether an earlier attack occurred or which method it used.',
    'exploit': 'Saved exploit facts support checking affected systems; public code, a patch or a missing '
    'catalog claim does not settle whether an earlier attack occurred or which method it used.',
    'indicator': "Saved mentions support checking a value's source, review state and age. "
    'A mention is not a harmful verdict.',
    'campaign': 'Explicit campaign links support joint review; shared names, methods or indicators alone '
    'do not establish related events.',
    'industry': 'Cited groups and separate sector mentions or group links support choosing checks; '
    'this is not a threat ranking or proof that a catalog method was used against this sector.',
}


def evidence_sections(
    kind: str,
    *,
    attack_version: str,
    has_queries: bool = False,
    selection: tuple[str, ...] = (),
) -> tuple[GuideSection, GuideSection]:
    """One four-line general evidence block, plus distinct selection facts and handling exclusions.

    Query-specific blind spots remain next to the examples. Callers pass fixed selection wording and
    reader-visible counts, never publisher text. These notes grant no access or verification status.
    """
    unrun = 'No search, exploit or rule has run. '
    if has_queries:
        unrun += 'Example queries have not been verified against your systems. '
    unrun += 'Confirm your scope, dates and log coverage in your hunt tool.'
    limits = GuideSection(
        'Gaps and limits',
        (
            _SUPPORT[kind],
            'This is not proof that your systems are affected or who caused an event; '
            'a match is a lead to review, and no match does not prove safety.',
            unrun,
            'Only current reports within your sharing limit are used; report bodies, publisher summaries '
            'and private notes are left out. Keep the TLP label and read each source for context '
            'and reuse terms.',
        ),
    )
    details = [
        'Only eligible reviewed indicators are listed; unreviewed, known safe, warning-listed and '
        'expired-verdict values are left out. An accepted indicator may still have an unknown verdict.',
        f'Technique and log guidance comes from MITRE ATT&CK {attack_version}. '
        'Some techniques have no log-based check in this edition.',
    ]
    if kind == 'actor':
        details.append(
            'Current means the saved report version, not recent attacker activity. '
            'Catalog entry dates are record updates, not attack dates.'
        )
    if kind in ('document', 'cve', 'exploit', 'indicator', 'campaign'):
        details.append('Techniques come from saved report tags or explicit campaign links.')
    return limits, GuideSection('Evidence selection', (*details, *selection))


def query_overview(languages: frozenset[str]) -> tuple[str, ...]:
    """Describe only the languages of supported examples that can be printed in this plan."""
    if not languages:
        return ()
    lines = [
        'These Windows starter queries need the fields and log sources named in each playbook. '
        'Set your own dates and scope.'
    ]
    if 'kql' in languages:
        lines.append('Use the KQL queries with Microsoft Defender XDR tables.')
    if 'spl' in languages:
        lines.append(
            'Use the SPL queries with the Splunk Common Information Model (CIM) data models '
            'or raw events named in each playbook.'
        )
    windowed = [name for key, name in (('kql', 'Defender'), ('spl', 'Splunk')) if key in languages]
    if windowed:
        platforms = ' and '.join(windowed)
        verb = 'use' if len(windowed) > 1 else 'uses'
        lines.append(
            f'{platforms} {verb} a seven-day example window. '
            f'{platforms} examples show up to 200 rows or grouped results. '
            'Narrow the dates and systems, or adapt the cap for a full review.'
        )
    if 'elastic-eql' in languages:
        lines.append('Elastic EQL needs mapped Elastic Common Schema fields.')
    if 'security-onion' in languages:
        lines.append('Security Onion Hunt uses Lucene clauses in Onion Query Language (OQL), not EQL.')
    external = [
        name
        for key, name in (('elastic-eql', 'Elastic'), ('security-onion', 'Security Onion'))
        if key in languages
    ]
    if external:
        verb = 'use' if len(external) > 1 else 'uses'
        lines.append(
            f'{" and ".join(external)} {verb} their own result controls. '
            'Set the time range and result limits in those tools before searching.'
        )
    return tuple(lines)
