"""Reviewed guidance chosen by concrete saved findings; no copied body prose or inferred attribution."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .digest_eligibility import article_eligibility, finding_clauses
from .services.brief import BriefDocument


@dataclass(frozen=True)
class ReportAngle:
    key: str
    topic: str
    signal: str
    patterns: tuple[str, ...]
    why: str
    check: str


# Every pattern must match the SAME affirmative finding clause. Titles are never method evidence.
ANGLES = (
    ReportAngle(
        'installer',
        'Software delivery',
        'tampered software installers',
        (r'\b(?:tampered|compromised|malicious)\b', r'\binstallers?\b'),
        'General context: a familiar installer can run unwanted code with the access of the person '
        'or service that starts it.',
        'Check where the named installers came from and which systems ran them. Compare installer '
        'child processes, new services and outbound connections with the expected software behavior.',
    ),
    ReportAngle(
        'credential-attacks',
        'Account access attempts',
        'credential attacks',
        (r'\bcredential attacks?\b',),
        'General context: an attempted sign-in and a successful account takeover are different findings. '
        'They need different evidence.',
        'Compare failed sign-ins with later successes on the same accounts and systems. Review exposed '
        'sign-in services and the reported attempt patterns before treating a match as compromise.',
    ),
    ReportAngle(
        'web-attempts',
        'Web-facing services',
        'attempts to exploit web applications',
        (r'\battempts? to exploit web applications?\b',),
        'General context: an exploit attempt can reveal an exposed entry point '
        'without proving that it worked.',
        'Check the named web services and access paths against your inventory. Compare request and error '
        'logs with application or process events to distinguish attempts from successful execution.',
    ),
    ReportAngle(
        'supply-chain',
        'Software supply chain',
        'malicious packages or a compromised software supply chain',
        (
            r'\b(?:malicious packages?|typosquat\w*|supply[ -]chain (?:attack|compromise)|'
            r'compromised (?:package|update|repository))\b',
        ),
        'General context: trusted packages and updates can carry unwanted code into build and user systems.',
        'Check dependency and build records for the packages and versions named in the report. '
        'Review install scripts, unexpected package sources and the systems that received them.',
    ),
    ReportAngle(
        'remote-login',
        'Remote sign-in attacks',
        'SSH password guessing',
        (r'\bssh\b', r'\b(?:guess\w*|brute[ -]force|password spray\w*)\b'),
        'General context: repeated guesses can expose weak service accounts on internet-facing systems.',
        'If you expose SSH, compare failed and successful sign-ins for the named account patterns. '
        'Check unusual source addresses, new keys and activity after a successful sign-in.',
    ),
    ReportAngle(
        'credentials',
        'Passwords and sessions',
        'credential or session theft',
        (
            r'\b(?:credential (?:theft|harvesting|stealing)|stolen credentials|infostealer|'
            r'password stealer|(?:session|token|cookie) theft|stole (?:passwords|tokens|cookies))\b',
        ),
        'General context: stolen passwords or sessions can let an attacker use an account without malware '
        'on each system they reach.',
        'Check sign-in and session logs for the accounts and times in the report. Review new devices, '
        'unusual session reuse and changes to access or recovery settings.',
    ),
    ReportAngle(
        'phishing',
        'Mail and social lures',
        'phishing-related activity',
        (r'\b(?:phishing|smishing|vishing)\b',),
        'General context: a lure can connect a mail event to a stolen sign-in or code running on a device.',
        'Compare the reported lure, sender and link patterns with mail and web logs. Where a user opened '
        'the content, check the next sign-in and device events before drawing a conclusion.',
    ),
    ReportAngle(
        'ai-tooling',
        'Attacker tools and automation',
        'AI-assisted attack tooling',
        (
            r'\b(?:ai[ -]assisted|agentic|artificial intelligence|language models?)\b',
            r'\b(?:framework|tools?|tooling|agents?|automation|automated|swarm)\b',
        ),
        'General context: automated tools can combine familiar steps. Their use does not by itself '
        'show a new exploit or a higher success rate.',
        'Start with the commands, files and network paths named in the report. Compare process and '
        'connection records; an AI label alone is not a useful detection rule.',
    ),
    ReportAngle(
        'linux',
        'Linux systems',
        'Linux malware or intrusion activity',
        (r'\blinux\b', r'\b(?:malware|backdoor|rootkit|botnet|intrusion|attackers?|threat actors?)\b'),
        'General context: Linux hosts often hold service keys and workloads, so a device finding can '
        'also raise questions about access to nearby services.',
        'For Linux hosts in scope, review the named processes, files and outbound connections. '
        'Check service changes, scheduled tasks and key use around the same times.',
    ),
    ReportAngle(
        'ransomware',
        'Ransomware',
        'ransomware activity',
        (r'\bransomware\b',),
        'General context: ransomware can disrupt access to files and services. A report about one '
        'operation does not establish that your systems are affected.',
        'Compare the reported entry path and tools with remote access and device logs. Check backup '
        'separation and restore records; do not assume data theft unless the evidence supports it.',
    ),
    ReportAngle(
        'data-theft',
        'Data access and theft',
        'data theft or exfiltration',
        (r'\b(?:exfiltrat\w*|data theft|stole data|stolen data)\b',),
        'General context: unusual data access and outbound transfers can matter '
        'even without file encryption.',
        'Check access to the named data stores, then compare large transfers with expected work. '
        'Keep account, device and destination evidence together when reviewing a possible match.',
    ),
    ReportAngle(
        'malware-components',
        'Malware components',
        'loader or plugin architecture',
        (r'\b(?:architecture|plugins?)\b', r'\bloaders?\b'),
        'General context: a loader and its later components can leave different traces. '
        'Seeing one file does not establish that every component ran.',
        'Use the report to separate the loader from later files and modules. Compare file creation, '
        'process starts and network events, and record which stages your evidence actually supports.',
    ),
    ReportAngle(
        'remote-access',
        'Malware and remote access',
        'backdoor or remote-access malware',
        (r'\b(?:backdoors?|remote access trojans?|rats?)\b',),
        'General context: remote-access malware can give an intruder a way to return and run more tools.',
        'Compare the named files and processes with device records. Review their parent processes, '
        'network connections and persistence changes; separate approved remote tools from unknown ones.',
    ),
    ReportAngle(
        'malware',
        'Malware tradecraft',
        'malware analysis',
        (r'\b(?:malware|loaders?|trojans?|rootkits?|botnets?)\b',),
        'General context: how code arrives and runs is often more useful for a hunt '
        'than its family name alone.',
        'Read the report for the entry path and execution chain. Compare those steps with file, process '
        'and connection records, and note where your logging cannot test the reported behavior.',
    ),
)


def report_angles(doc: BriefDocument) -> tuple[ReportAngle, ...]:
    """Use only recognized affirmative findings; ineligible articles and title-only methods yield nothing."""
    if not article_eligibility(doc).eligible:
        return ()
    clauses = [text for kind, text in finding_clauses(doc) if kind == 'technical-observation']
    matched = tuple(
        angle
        for angle in ANGLES
        if any(all(re.search(pattern, clause, re.I) for pattern in angle.patterns) for clause in clauses)
    )
    # Generic malware adds no new detail when a specific behavior is available.
    return tuple(angle for angle in matched if angle.key != 'malware' or len(matched) == 1)[:2]
