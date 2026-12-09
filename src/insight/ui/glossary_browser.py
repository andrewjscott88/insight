"""Browser protections and the diagnostic entries they can add to the audit log."""

BROWSER_GLOSSARY: tuple[tuple[str, str], ...] = (
    (
        'CSP (content security policy)',
        'Rules that tell your browser which code and styles it may load. In report mode, the browser '
        'tells Insight when a rule would block something. In enforce mode, it also blocks that item.',
    ),
    (
        'Browser policy report',
        'A claim from a browser that a page broke a safety rule. Insight saves a short note in the audit '
        'log. The claim is not proof of an attack. It does not save page text, web addresses or code.',
    ),
)
