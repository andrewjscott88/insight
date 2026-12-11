"""Pure Markdown and PDF renders of the supplied validated v2 document."""

from __future__ import annotations

import re

from .hunt_guide import query_languages
from .hunt_guide_display import rendering_guide
from .hunt_guide_prose import markdown_text, prose_line
from .hunt_guide_schema import HuntGuideV2
from .ioc_export import defang_text
from .pdf_writer import BOLD, Block, code, heading, paragraph, printable, render


def _markdown(text: str) -> str:
    return markdown_text(text)


def to_markdown(document: HuntGuideV2) -> str:
    guide = rendering_guide(document)
    lines = [
        f'# {_markdown(defang_text(guide.title))}',
        '',
        f'TLP:{guide.tlp} | Created: {_markdown(guide.created_at)}',
        '',
        _markdown(defang_text(guide.summary)),
    ]
    if guide.content_hash:
        lines += [
            '',
            f'Guide ID: `{guide.id}` | Schema: `{guide.schema_version}`',
            f'Content SHA-256: `{guide.content_hash}`',
            f'Build commit: `{guide.build_commit}` | ATT&CK release: {_markdown(guide.attack_release)}',
            f'Review again by: {_markdown(guide.valid_until)}. Downloads always recheck current access.',
        ]
    for section in guide.sections:
        lines += ['', f'## {_markdown(defang_text(section.title))}', '']
        lines += [
            '- '
            + prose_line(
                line, section.reference_urls, section.code_identifiers, defang=defang_text, markdown=True
            )
            for line in section.lines
        ]
        for query in section.queries:
            fence = '`' * max(3, 1 + max((len(run) for run in re.findall(r'`+', query.text)), default=0))
            lines += [
                '',
                f'### {_markdown(query.title)}',
                '',
                fence + query.language,
                query.text,
                fence,
            ]
    lines += ['', 'Built by Insight from saved intelligence and fixed guidance. No AI wrote this guide.', '']
    return '\n'.join(lines)


def to_pdf(document: HuntGuideV2) -> bytes:
    guide = rendering_guide(document)
    blocks = [
        Block('H1', [(BOLD, defang_text(guide.title))], size=18, leading=23, before=0),
        paragraph(f'Created: {guide.created_at} | TLP:{guide.tlp}', grey=True),
        paragraph(defang_text(guide.summary)),
        paragraph(
            'Evidence indicators use [.] and hxxp so they are not opened by mistake. '
            + ('Example queries keep their original syntax. ' if query_languages(guide.sections) else '')
            + 'Built by Insight from saved intelligence and fixed guidance. No AI wrote this guide.',
            size=9,
            leading=12,
            before=4,
            grey=True,
        ),
    ]
    if guide.content_hash:
        blocks += [
            paragraph(f'Guide ID: {guide.id} | Schema: {guide.schema_version}', size=9, leading=12),
            paragraph(f'Content SHA-256: {guide.content_hash}', size=9, leading=12),
            paragraph(
                f'Build commit: {guide.build_commit} | ATT&CK release: {guide.attack_release}',
                size=9,
                leading=12,
            ),
            paragraph(f'Review again by: {guide.valid_until}', size=9, leading=12),
        ]
    for section in guide.sections:
        blocks.append(heading(defang_text(section.title)))
        blocks += [
            paragraph(
                prose_line(line, section.reference_urls, section.code_identifiers, defang=defang_text),
                before=4,
                leading=14,
            )
            for line in section.lines
        ]
        for query in section.queries:
            example = code(query.text)
            blocks.append(
                paragraph(
                    f'{query.title} ({query.language.upper()})',
                    before=8,
                    keep_with_next=example.before + len(query.text.split('\n')) * example.leading,
                )
            )
            blocks.append(example)
    if not all(printable(text) for block in blocks for _, text in block.runs):
        blocks.insert(
            4,
            paragraph(
                'Some characters cannot be shown here and print as "?". The Markdown keeps them.',
                size=9,
                leading=12,
                before=4,
                grey=True,
            ),
        )
    return render(
        blocks,
        title=defang_text(guide.title),
        subject=f'Threat hunt guide, TLP:{guide.tlp}',
        tlp=guide.tlp,
        when=guide.created_at,
    )
