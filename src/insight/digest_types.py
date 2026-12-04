"""Bounded, immutable digest snapshots; plain text and evidence references, never generated prose."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from math import isclose
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

Cadence = Literal['daily', 'weekly']
Trend = Literal['rising', 'new', 'steady', 'quieter', 'no-history']


class _View(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)


class DigestEvidence(_View):
    document_id: str = Field(min_length=1, max_length=36)
    title: str = Field(max_length=300)
    source_name: str = Field(max_length=160)
    collected_at: str = Field(max_length=40)
    published_on: str | None = Field(default=None, max_length=10)
    catalog_added_on: str | None = Field(default=None, max_length=10)
    timing: Literal['dated-in-window', 'catch-up', 'date-unknown', 'continuing'] = 'date-unknown'
    source_kind: str = Field(default='', max_length=80)
    publisher_family: str = Field(default='', max_length=160)


class DigestStory(_View):
    key: str = Field(max_length=80)
    title: str = Field(max_length=200)
    body: str = Field(max_length=1_600)
    what_to_check: str = Field(max_length=600)
    evidence: tuple[DigestEvidence, ...] = Field(default=(), max_length=5)
    selection_basis: str = Field(default='', max_length=600)
    why_matters: str = Field(default='', max_length=800)
    timing: Literal['current', 'continuing'] = 'current'
    claim_label: str = Field(default='', max_length=160)
    topic: str = Field(default='', max_length=120)
    evidence_basis: str = Field(default='', max_length=600)


class DigestTheme(_View):
    key: str = Field(max_length=80)
    name: str = Field(max_length=120)
    reports: int = Field(ge=0)
    sources: int = Field(ge=0)
    previous_reports: int = Field(ge=0)
    report_share: float = Field(default=0, ge=0, le=1, allow_inf_nan=False)
    baseline_share: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    usual_per_period: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    change: Trend
    evidence: tuple[DigestEvidence, ...] = Field(default=(), max_length=5)
    publisher_families: int = Field(default=0, ge=0)
    evidence_groups: int = Field(default=0, ge=0)


class DigestKev(_View):
    cve: str = Field(pattern=r'^CVE-\d{4}-\d{4,}$', max_length=40)
    product: str = Field(max_length=300)
    date_added: str = Field(max_length=10)
    ransomware: bool
    evidence: tuple[DigestEvidence, ...] = Field(default=(), max_length=5)


class DigestEpss(_View):
    cve: str = Field(pattern=r'^CVE-\d{4}-\d{4,}$', max_length=40)
    probability: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    score_date: str = Field(default='', max_length=10)
    checked_at: str = Field(default='', max_length=40)
    status: Literal['current', 'stale', 'missing', 'future', 'invalid']

    @model_validator(mode='after')
    def _usable(self) -> Self:
        if (self.probability is not None) != (self.status in ('current', 'stale')):
            raise ValueError('Only dated current or stale estimates may contain a probability')
        return self


class DigestVulnerabilityContext(_View):
    known_exploited: int = Field(ge=0)
    new_kev: int = Field(ge=0)
    ransomware: int = Field(ge=0)
    kev_items: tuple[DigestKev, ...] = Field(default=(), max_length=5)
    epss_items: tuple[DigestEpss, ...] = Field(default=(), max_length=5)
    current_scores: int = Field(default=0, ge=0)
    stale_scores: int = Field(default=0, ge=0)
    missing_scores: int = Field(default=0, ge=0)
    unusable_scores: int = Field(default=0, ge=0)
    summary: tuple[str, ...] = Field(max_length=5)
    caveat: str = Field(max_length=1_000)


class DigestSourceCoverage(_View):
    publisher_family: str = Field(max_length=160)
    source_kind: str = Field(max_length=80)
    reports: int = Field(ge=0)
    share: float = Field(ge=0, le=1, allow_inf_nan=False)


class DigestWeeklyTopic(_View):
    key: str = Field(max_length=80)
    name: str = Field(max_length=120)
    reports: int = Field(ge=1)
    publisher_families: int = Field(ge=1)
    evidence_groups: int = Field(ge=1)
    pattern: Literal['recurring', 'isolated']
    change: Literal['more-reporting', 'less-reporting', 'not-established'] = 'not-established'
    previous_reports: int | None = Field(default=None, ge=0)
    body: str = Field(max_length=1_000)
    why_matters: str = Field(max_length=800)
    what_to_check: str = Field(max_length=600)
    evidence: tuple[DigestEvidence, ...] = Field(min_length=1, max_length=5)

    @model_validator(mode='after')
    def _breadth(self) -> Self:
        if self.publisher_families > self.reports:
            raise ValueError('Weekly publishers cannot exceed distinct reports')
        if self.evidence_groups > min(self.reports, self.publisher_families):
            raise ValueError('Weekly origin breadth cannot exceed reports or publisher families')
        if (self.pattern == 'recurring') != (self.evidence_groups >= 2):
            raise ValueError('Recurring weekly reporting needs at least two grouped origins')
        if self.change != 'not-established' and (self.previous_reports is None or self.evidence_groups < 2):
            raise ValueError('Weekly comparisons need a baseline and more than one current origin')
        if self.previous_reports is not None and (
            (self.change == 'more-reporting' and self.reports <= self.previous_reports)
            or (self.change == 'less-reporting' and self.reports >= self.previous_reports)
        ):
            raise ValueError('Weekly comparison direction must agree with report counts')
        if len({item.document_id for item in self.evidence}) != len(self.evidence):
            raise ValueError('Weekly topic evidence references must be distinct')
        return self


class DigestWeeklySynthesis(_View):
    topics: tuple[DigestWeeklyTopic, ...] = Field(default=(), max_length=3)
    basis: str = Field(max_length=1_000)
    comparison_note: str = Field(max_length=800)


class Digest(_View):
    format: Literal['insight-digest-1'] = 'insight-digest-1'
    cadence: Cadence
    window_start: str = Field(max_length=40)
    window_end: str = Field(max_length=40)
    as_of: str = Field(max_length=40)
    headline: str = Field(max_length=200)
    summary: tuple[str, ...] = Field(max_length=5)
    decision_question: str = Field(max_length=400)
    selection_basis: tuple[str, ...] = Field(default=(), max_length=5)
    stories: tuple[DigestStory, ...] = Field(max_length=5)
    themes: tuple[DigestTheme, ...] = Field(max_length=20)
    vulnerabilities: DigestVulnerabilityContext
    coverage: tuple[str, ...] = Field(max_length=40)
    report_count: int = Field(ge=0)
    source_count: int = Field(ge=0)
    tlp: Literal['CLEAR', 'GREEN', 'AMBER', 'AMBER+STRICT', 'RED']
    truncated: bool
    # Every contributing report, including baseline/counts and evidence not shown among the top five.
    source_ids: tuple[str, ...] = Field(max_length=10_100)
    # Additions default so immutable insight-digest-1 snapshots remain readable.
    since_last_count: int | None = Field(default=None, ge=0)
    since_last_at: str | None = Field(default=None, max_length=40)
    continuing_report_count: int = Field(default=0, ge=0)
    publication_date_unknown_count: int = Field(default=0, ge=0)
    catchup_report_count: int = Field(default=0, ge=0)
    coverage_summary: str = Field(default='', max_length=600)
    vulnerability_scope: Literal['current', 'continuing'] = 'current'
    context_stories: tuple[DigestStory, ...] = Field(default=(), max_length=3)
    threat_updates: tuple[DigestStory, ...] = Field(default=(), max_length=3)
    source_mix: tuple[DigestSourceCoverage, ...] = Field(default=(), max_length=100)
    primary_report_count: int = Field(default=0, ge=0)
    evidence_policy: str = Field(default='', max_length=80)
    weekly_synthesis: DigestWeeklySynthesis | None = None

    @model_validator(mode='after')
    def _consistent(self) -> Self:
        moments = [
            datetime.fromisoformat(value) for value in (self.window_start, self.window_end, self.as_of)
        ]
        if any(value.tzinfo is None or value.utcoffset() != timedelta(0) for value in moments):
            raise ValueError('Digest timestamps must be aware UTC times')
        start, end, generated = (value.astimezone(UTC) for value in moments)
        if not start < end <= generated or end - start > timedelta(days=8):
            raise ValueError('Digest window must end by generation time and cover at most eight days')
        if self.since_last_at is not None:
            previous = datetime.fromisoformat(self.since_last_at)
            if previous.tzinfo is None or previous.utcoffset() != timedelta(0) or previous > end:
                raise ValueError('The previous cutoff must be UTC and no later than this cutoff')
        ids = set(self.source_ids)
        if len(ids) != len(self.source_ids) or any(not value or len(value) > 36 for value in ids):
            raise ValueError('Digest source IDs must be unique document references')
        references = [
            item
            for story in (*self.stories, *self.context_stories, *self.threat_updates)
            for item in story.evidence
        ]
        references += [item for theme in self.themes for item in theme.evidence]
        references += [item for kev in self.vulnerabilities.kev_items for item in kev.evidence]
        if self.weekly_synthesis is not None:
            if self.cadence != 'weekly':
                raise ValueError('Weekly synthesis cannot appear in a daily digest')
            topics = self.weekly_synthesis.topics
            if len({topic.key for topic in topics}) != len(topics):
                raise ValueError('Weekly synthesis topics must be distinct')
            if sum(topic.reports for topic in topics) > self.primary_report_count:
                raise ValueError('Weekly topic counts cannot exceed eligible reporting')
            references += [item for topic in topics for item in topic.evidence]
            if any(item.source_kind == 'News context' for topic in topics for item in topic.evidence):
                raise ValueError('News context cannot establish a weekly topic')
        if any(item.document_id not in ids for item in references):
            raise ValueError('Digest evidence must be included among its contributing reports')
        if len({story.key for story in self.stories}) != len(self.stories):
            raise ValueError('Digest stories must be distinct')
        if len({story.key for story in self.context_stories}) != len(self.context_stories):
            raise ValueError('Digest context stories must be distinct')
        if len({story.key for story in self.threat_updates}) != len(self.threat_updates):
            raise ValueError('Digest threat updates must be distinct')
        if self.primary_report_count > self.report_count:
            raise ValueError('Priority report count cannot exceed all current reports')
        if self.evidence_policy in (
            'source-aware-v1',
            'threat-updates-v1',
            'technical-stories-v1',
            'weekly-synthesis-v1',
        ):
            mix_keys = [(item.publisher_family, item.source_kind) for item in self.source_mix]
            if len(set(mix_keys)) != len(mix_keys):
                raise ValueError('Digest source coverage entries must be distinct')
            if sum(item.reports for item in self.source_mix) != self.report_count:
                raise ValueError('Digest source coverage must account for all current reports')
            if any(
                not isclose(
                    item.share,
                    item.reports / self.report_count if self.report_count else 0,
                    rel_tol=1e-9,
                    abs_tol=1e-9,
                )
                for item in self.source_mix
            ):
                raise ValueError('Digest source shares must match current report counts')
            priority = [item for story in (*self.stories, *self.threat_updates) for item in story.evidence]
            priority += [item for theme in self.themes for item in theme.evidence]
            priority += [item for kev in self.vulnerabilities.kev_items for item in kev.evidence]
            if any(item.source_kind == 'News context' for item in priority):
                raise ValueError('News context cannot establish a priority, theme or exploitation claim')
        if self.evidence_policy in ('threat-updates-v1', 'technical-stories-v1', 'weekly-synthesis-v1'):
            if self.context_stories:
                raise ValueError('Threat-update editions cannot contain journalism context stories')
            stories = (*self.stories, *self.threat_updates)
            if len({story.key for story in stories}) != len(stories):
                raise ValueError('Digest priorities and threat updates must have distinct keys')
            priority_ids = {item.document_id for story in self.stories for item in story.evidence}
            update_ids: set[str] = set()
            for update in self.threat_updates:
                if not update.evidence:
                    raise ValueError('Threat updates require linked report evidence')
                if update.timing != 'current' or any(item.timing == 'continuing' for item in update.evidence):
                    raise ValueError('Threat updates cannot contain continuing-watch evidence')
                evidence_ids = {item.document_id for item in update.evidence}
                if evidence_ids & (priority_ids | update_ids) or len(evidence_ids) != len(update.evidence):
                    raise ValueError('Threat updates cannot repeat priority or update evidence')
                update_ids.update(evidence_ids)
        if self.evidence_policy in ('technical-stories-v1', 'weekly-synthesis-v1'):
            if self.threat_updates:
                raise ValueError('Technical-story editions keep findings in one story list')
            used: set[str] = set()
            for story in self.stories:
                refs = {item.document_id for item in story.evidence}
                if not refs or refs & used or len(refs) != len(story.evidence):
                    raise ValueError('Technical stories require distinct report evidence')
                if not story.topic or not story.evidence_basis:
                    raise ValueError('Technical stories require a topic and evidence basis')
                used.update(refs)
        if self.evidence_policy == 'weekly-synthesis-v1' and self.weekly_synthesis is None:
            raise ValueError('Weekly synthesis policy requires its saved synthesis')
        return self
