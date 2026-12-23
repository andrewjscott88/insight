"""Architecture fitness functions: layering rules that code review alone tends to miss.

Decision 4/5: the UI and the JSON API share one query layer (``insight.services``). Neither front end may
build SQL, so search semantics, revision handling and auditing cannot drift apart again.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from starlette.routing import BaseRoute

import insight
from insight.permissions import Permission
from insight.web.route_permissions import PUBLIC_ROUTES, ROUTE_PERMISSIONS

PACKAGE = Path(insight.__file__).parent
UI_MODULES = sorted((PACKAGE / 'ui').glob('*.py'))
WEB_MODULES = sorted((PACKAGE / 'web').rglob('*.py'))
FRONT_ENDS = [*UI_MODULES, *WEB_MODULES, PACKAGE / 'main.py']
SERVICE_MODULES = sorted((PACKAGE / 'services').glob('*.py'))
SQL_BUILDERS = {'select', 'insert', 'update', 'delete', 'func', 'or_', 'and_', 'text'}
ORM_CLASSES = {'Document', 'Entity', 'Observation', 'Note', 'AuditEvent', 'KEVRecord', 'WatchTerm'}
ORM_CLASSES |= {'SourceRating', 'HuntPackage', 'HuntPackageItem', 'Sighting', 'CaseJudgement'}
ORM_CLASSES |= {'CaseJudgementItem', 'CaseGap', 'CaseVersion'}
ORM_CLASSES |= {'SoftwareDocument', 'HuntGuideSnapshot'}
ORM_CLASSES |= {'TelemetryEnvironment', 'TelemetryBackend', 'TelemetrySource'}
ORM_CLASSES |= {'ActorCampaign'}
ORM_CLASSES |= {'ActorAliasDecision'}
ORM_CLASSES |= {'OperatorSource'}
ORM_CLASSES |= {'SourceRun', 'Enrichment', 'ApiKey', 'Job', 'Schedule', 'FetchState', 'EntityAssessment'}
ORM_CLASSES |= {'DocumentTechnique', 'SourceSwitch', 'LookupFailure'}
ORM_CLASSES |= {'ThreatActor', 'ActorDocument', 'IndustryClaim', 'DetectionRule', 'RuleLink'}
ORM_CLASSES |= {'Hunt', 'HuntCheck', 'ExploitSignal', 'Case', 'CaseItem'}
ORM_CLASSES |= {'Requirement', 'RequirementCriterion', 'RequirementEvidence'}
ORM_CLASSES |= {'User', 'OperatorSession'}
ORM_CLASSES |= {'DigestEdition', 'DigestSchedule'}
ORM_CLASSES |= {'DigestCollectionBatch', 'DigestCollectionSource', 'DigestRun'}


def imports(path: Path) -> list[tuple[str, str]]:
    """``(module, name)`` for every ``from module import name`` (relative modules keep their dots)."""
    found: list[tuple[str, str]] = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom):
            module = '.' * node.level + (node.module or '')
            found.extend((module, alias.name) for alias in node.names)
        elif isinstance(node, ast.Import):
            found.extend((alias.name, '') for alias in node.names)
    return found


def test_ui_package_was_split() -> None:
    assert len(UI_MODULES) >= 8
    assert all(len(p.read_text().splitlines()) < 300 for p in UI_MODULES), 'keep UI modules small'


def test_services_is_a_package_of_small_domain_modules() -> None:
    """B3: one module per domain, so new features land in their own module instead of a 1,300-line file."""
    assert not (PACKAGE / 'services.py').exists()
    names = {p.stem for p in SERVICE_MODULES}
    assert {'tlp', 'audit', 'documents', 'search', 'entities', 'exports', 'triage', 'jobs', 'access'} <= names
    domain = [p for p in SERVICE_MODULES if p.name != '__init__.py']
    assert all(len(p.read_text().splitlines()) < 400 for p in domain), 'keep service modules small'
    # __init__ holds no logic: only its docstring, the re-export of every public name, and ``__all__``.
    for node in ast.parse((PACKAGE / 'services' / '__init__.py').read_text()).body:
        docstring = isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        re_export = isinstance(node, ast.ImportFrom) and (node.level == 1 or node.module == '__future__')
        exported = isinstance(node, ast.Assign) and [ast.unparse(t) for t in node.targets] == ['__all__']
        assert docstring or re_export or exported, ast.unparse(node)[:80]


def test_the_tlp_core_imports_nothing_from_its_siblings() -> None:
    """``services.tlp`` decides what a reader may see; keep it small and free of other domains' logic."""
    sibling = {p.stem for p in SERVICE_MODULES} - {'__init__'}
    for module, name in imports(PACKAGE / 'services' / 'tlp.py'):
        assert module.lstrip('.') not in sibling, module
        assert not (module == '.' and name in sibling), name


def test_every_public_service_name_is_re_exported() -> None:
    """Callers write ``services.ingest(...)``; a name missing from ``__init__`` would break them silently."""
    from insight import services

    for path in SERVICE_MODULES:
        if path.stem == '__init__':
            continue
        tree = ast.parse(path.read_text())
        public = {
            node.name
            for node in tree.body
            if isinstance(node, ast.FunctionDef | ast.ClassDef) and not node.name.startswith('_')
        }
        missing = sorted(name for name in public if name not in services.__all__)
        assert missing == [], f'services/{path.name}: add {missing} to services/__init__.py'


def test_the_web_front_end_is_split_by_area() -> None:
    """B3: ``main.py`` only re-exports; routes live in one module per area under ``insight/web/routes/``."""
    assert not re.search(r'@app\.(get|post|put|delete)\(', (PACKAGE / 'main.py').read_text())
    routes = {p.stem for p in (PACKAGE / 'web' / 'routes').glob('*.py')} - {'__init__'}
    assert {'documents', 'triage', 'exports', 'entities', 'sources', 'workspace'} <= routes
    assert all(len(p.read_text().splitlines()) < 400 for p in WEB_MODULES), 'keep web modules small'


@pytest.mark.parametrize('path', FRONT_ENDS, ids=lambda p: p.name)
def test_front_ends_do_not_build_sql(path: Path) -> None:
    for module, name in imports(path):
        if module == 'sqlalchemy' or module.startswith('sqlalchemy.sql'):
            assert name not in SQL_BUILDERS, (
                f'{path.name} builds SQL ({name}); add a service function instead'
            )
        assert not (module == 'sqlalchemy' and name == ''), f'{path.name} imports sqlalchemy wholesale'


@pytest.mark.parametrize('path', UI_MODULES, ids=lambda p: p.name)
def test_ui_does_not_touch_orm_classes(path: Path) -> None:
    for module, name in imports(path):
        if module.endswith('models'):
            assert name not in ORM_CLASSES, f'{path.name} imports ORM class {name}; use insight.services'


@pytest.mark.parametrize('path', UI_MODULES, ids=lambda p: p.name)
def test_ui_does_not_depend_on_the_api_module(path: Path) -> None:
    assert all(not module.endswith('main') for module, _ in imports(path))
    assert all('web' not in module.split('.') for module, _ in imports(path))


#: Service functions that read or change reports. Every call from the API must pass the caller's TLP limit
#: (``max_tlp=``), or a TLP-limited API key could see reports above its limit (ADR 0014).
TLP_AWARE_SERVICES = {
    'actor_alias_candidates',
    'record_actor_alias_decision', 'search_catalog_groups',
    'digest_preview', 'preview_digest_edition', 'publish_digest_edition',
    'get_digest_edition', 'list_digest_editions', 'withdraw_digest_edition', 'digest_archive_page',
    'cached_censys_context', 'eligible_censys_ip', 'store_censys_context',
    'hunt_guide', 'hunt_guide_coverage', 'hunt_guide_choices',
    'hunt_guide_source_choices', 'link_hunt_guide_source',
    'create_hunt_package_from_guide', 'get_hunt_guide_changes', 'compare_hunt_guide_hashes',
    'review_hunt_guide',
    'actor_timeline', 'actor_campaigns', 'link_actor_campaign', 'unlink_actor_campaign',
    'mcp_read',
    'cached_pivots', 'eligible_pivot', 'store_pivot',
    'DocumentQuery', 'detail', 'list_entities', 'entity_documents', 'count_entity_documents', 'stats',
    'set_document_status', 'set_observation_status', 'add_note', 'ingest', 'brief_data',
    'assess_entity', 'entity_assessment', 'entity_seen', 'blocklist',
    'document_techniques', 'tag_technique', 'untag_technique', 'technique_summary', 'technique_documents',
    'landscape_data', 'cve_score_view', 'cve_signals',
    'industry_profile', 'industry_counts', 'list_actors', 'resolve_group', 'create_actor', 'analyst_claims',
    'linked_reports', 'link_report', 'unlink_report', 'record_industry_claim', 'guide_data',
    'hunts_for', 'get_hunt', 'start_hunt', 'update_hunt', 'record_check',
    'list_rules', 'add_rule', 'get_rule', 'delete_rule', 'link_rule', 'unlink_rule',
    'taxii_collection_objects', 'ranked_search', 'build_graph', 'exploit_context',
    'list_cases', 'create_case', 'get_case', 'update_case', 'delete_case', 'add_case_item',
    'remove_case_item',
    'add_case_note', 'close_case', 'reopen_case', 'case_timeline',
    'list_requirements', 'create_requirement', 'file_rfi', 'get_requirement', 'update_requirement',
    'delete_requirement', 'add_criterion', 'remove_criterion', 'add_evidence', 'remove_evidence',
    'answer_requirement', 'retire_requirement', 'reopen_requirement', 'document_requirements',
    'indicator_confidence', 'set_credibility', 'source_statistics',
    'list_hunt_packages', 'create_hunt_package', 'get_hunt_package', 'update_hunt_package',
    'delete_hunt_package', 'add_hunt_package_item', 'remove_hunt_package_item', 'publish_hunt_package',
    'list_telemetry_environments', 'get_telemetry_environment', 'create_telemetry_environment',
    'update_telemetry_environment', 'delete_telemetry_environment',
    'add_telemetry_backend', 'update_telemetry_backend', 'remove_telemetry_backend',
    'add_telemetry_source', 'update_telemetry_source', 'remove_telemetry_source',
    'retire_hunt_package', 'export_hunt_package', 'record_sighting', 'list_sightings', 'delete_sighting',
    'product_parts', 'add_judgement', 'update_judgement', 'remove_judgement', 'add_gap', 'remove_gap',
    'ask_gap', 'publish_product', 'product_view', 'export_product',
    'search_software', 'software_detail', 'software_reports', 'link_software_report',
    'unlink_software_report', 'report_software',
    'list_operator_sources', 'get_operator_source', 'create_operator_source', 'update_operator_source',
    'delete_operator_source', 'set_operator_source_enabled',
    'recent_jobs', 'recent_source_runs', 'export_document',
}  # fmt: skip


def test_api_routes_pass_the_callers_tlp_limit_to_services() -> None:
    # Digest publication and catalog source linking have workspace-only boundaries. Check those too;
    # this does not add an anonymous API exception or relax the existing API sweep.
    workspace_boundaries = [
        PACKAGE / 'ui' / 'digests.py',
        PACKAGE / 'services' / 'digest_editions.py',
        PACKAGE / 'ui' / 'hunt_guide_sources.py',
        PACKAGE / 'ui' / 'hunt_guide_changes.py',
    ]
    tree = ast.Module(
        body=[
            node
            for p in [*WEB_MODULES, PACKAGE / 'pivots.py', PACKAGE / 'censys.py', *workspace_boundaries]
            for node in ast.parse(p.read_text()).body
        ],
        type_ignores=[],
    )
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == 'services'
                and node.func.attr in TLP_AWARE_SERVICES
            )
            or (isinstance(node.func, ast.Name) and node.func.id == 'digest_preview')
        )
    ]
    names = {
        call.func.attr if isinstance(call.func, ast.Attribute) else call.func.id
        for call in calls
        if isinstance(call.func, (ast.Attribute, ast.Name))
    }
    assert names == TLP_AWARE_SERVICES
    missing = [
        f'{ast.unparse(call.func)} (line {call.lineno})'
        for call in calls
        if not any(kw.arg == 'max_tlp' for kw in call.keywords)
    ]
    assert missing == [], f'pass max_tlp=reader_limit(request): {missing}'
    lookups = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == 'get_document_or_404'
    ]
    assert lookups
    assert all(len(call.args) + len(call.keywords) == 3 for call in lookups), 'pass the TLP limit'


#: Tailwind classes with a fixed colour shade (``text-amber-300``) look right in one theme only.
FIXED_SHADE = re.compile(
    r'\b(?:text|bg|border|ring|outline|decoration|divide|fill|stroke)-'
    r'(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|'
    r'violet|purple|fuchsia|pink|rose)-\d{2,3}\b'
)
HEX_COLOUR = re.compile(r'#[0-9a-fA-F]{3,8}\b')


@pytest.mark.parametrize('path', [p for p in UI_MODULES if p.name != 'theme.py'], ids=lambda p: p.name)
def test_panels_use_theme_colours_only(path: Path) -> None:
    """Colours live in ``ui/theme.py`` as light and dark tokens; a hard-coded one breaks one of the themes."""
    source = path.read_text()
    assert not FIXED_SHADE.findall(source), f'{path.name}: use a theme class (e.g. text-warn) instead'
    assert not HEX_COLOUR.findall(source), f'{path.name}: colours belong in ui/theme.py PALETTES'


@pytest.mark.parametrize('path', UI_MODULES, ids=lambda p: p.name)
def test_responsive_visibility_does_not_use_quasars_hidden_class(path: Path) -> None:
    """Regression: ``hidden sm:block`` never shows, because Quasar's ``.hidden`` is ``!important``.

    The desktop tab labels and the header tagline were invisible at every width; use ``max-sm:hidden``.
    """
    assert not re.findall(
        r"'(?:[^']* )?hidden [^']*\b(?:sm|md|lg|xl):(?:block|flex|inline|grid)", path.read_text()
    )


@pytest.mark.parametrize('path', [p for p in UI_MODULES if p.name != 'messages.py'], ids=lambda p: p.name)
def test_messages_go_through_tell(path: Path) -> None:
    """Regression: messages vanished after ~5 s. ``messages.tell`` keeps them until dismissed (WCAG 2.2.1)."""
    assert 'ui.notify(' not in path.read_text(), f'{path.name}: use messages.tell(...) instead of ui.notify'


def test_timestamp_columns_use_the_utc_timestamp_type() -> None:
    """Issue #11 / ADR 0030: every moment is ``timestamptz`` on PostgreSQL. Only the two columns where ``''``
    means "never" stay text."""
    import sqlalchemy as sa

    from insight.models import Base, UtcTimestamp

    text_on_purpose = {('alerts', 'sent_at'), ('alert_targets', 'last_sent_at')}
    plain = [
        (name, column.name)
        for name, table in Base.metadata.tables.items()
        for column in table.columns
        if column.name.endswith('_at') and isinstance(column.type, sa.String)
    ]
    assert sorted(set(plain) - text_on_purpose) == []
    assert all(isinstance(Base.metadata.tables[t].columns[c].type, sa.String) for t, c in text_on_purpose), (
        'converted a text_on_purpose column: update ADR 0030 and this test'
    )
    assert any(isinstance(c.type, UtcTimestamp) for t in Base.metadata.tables.values() for c in t.columns)


# --------------------------------------------------------------------------- roles (ADR 0046)


def registered_routes(app: FastAPI) -> Iterator[APIRoute]:
    """Every API route, including those added with ``include_router``."""

    def walk(routes: Sequence[BaseRoute]) -> Iterator[APIRoute]:
        for route in routes:
            if isinstance(route, APIRoute):
                yield route
            else:
                included = getattr(getattr(route, 'original_router', None), 'routes', None)
                if included:
                    yield from walk(included)

    return walk(app.routes)


def requires_auth(route: APIRoute) -> bool:
    calls = (getattr(d.call, '__qualname__', '') for d in route.dependant.dependencies)
    return 'auth_dependency.<locals>.require_auth' in calls


def test_every_route_requires_authentication_and_names_a_permission(app: FastAPI) -> None:
    """A new route without ``require_auth`` or without a row in ``route_permissions`` fails here."""
    seen: set[tuple[str, str]] = set()
    for route in registered_routes(app):
        for method in (route.methods or set()) - {'HEAD'}:
            key = (method, route.path)
            seen.add(key)
            if key in PUBLIC_ROUTES:
                continue
            assert requires_auth(route), f'{method} {route.path} has no require_auth'
            assert key in ROUTE_PERMISSIONS, f'{method} {route.path}: add it to web/route_permissions.py'
    assert seen >= PUBLIC_ROUTES
    assert set(ROUTE_PERMISSIONS) <= seen, sorted(set(ROUTE_PERMISSIONS) - seen)
    assert len(seen) > 150


def _workspace_calls(path: Path) -> Iterator[tuple[str, ast.Call]]:
    for node in ast.walk(ast.parse(path.read_text())):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == 'ws'
            and node.func.attr in ('write', 'allowed', 'actor')
        ):
            yield node.func.attr, node


def _named_permission(call: ast.Call) -> Permission | None:
    if len(call.args) != 1 or call.keywords:
        return None
    arg = call.args[0]
    if isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name) and arg.value.id == 'Permission':
        return Permission[arg.attr]
    return None


@pytest.mark.parametrize('path', UI_MODULES, ids=lambda p: p.name)
def test_every_workspace_action_names_a_permission(path: Path) -> None:
    """``ws.write``, ``ws.allowed`` and ``ws.actor`` each take one ``Permission.NAME``, and nothing in the
    workspace names its own audit actor: the session's role is checked on every callback (ADR 0046)."""
    for name, call in _workspace_calls(path):
        assert _named_permission(call) is not None, f'{path.name}:{call.lineno}: ws.{name}(Permission.NAME)'
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.keyword) and node.arg == 'actor':
            assert not isinstance(node.value, ast.Constant), f'{path.name}:{node.value.lineno}: ws.actor(...)'


def test_every_permission_is_used() -> None:
    """The matrix has no permission that guards nothing (``docs/SECURITY.md`` lists them all)."""
    used = set(ROUTE_PERMISSIONS.values())
    for path in UI_MODULES:
        used |= {p for _, call in _workspace_calls(path) if (p := _named_permission(call)) is not None}
    assert used == set(Permission)


#: Service helpers that take a TLP limit as the ceiling for a label being written, not a reader's limit.
LABEL_CEILINGS = {'tlp_permitted', 'permitted_tlp_levels', 'stricter_limit'}


def test_the_workspace_passes_the_readers_tlp_limit_to_services() -> None:
    """Every workspace call to a service that can filter by TLP passes ``max_tlp=``, so a visitor reading the
    public view (``ws.reader_limit`` is CLEAR) never sees a report, verdict or link above it (ADR 0046)."""
    import inspect

    from insight import services

    filtering = set()
    for name in services.__all__:
        found = getattr(services, name)
        if callable(found):
            try:
                if 'max_tlp' in inspect.signature(found).parameters:
                    filtering.add(name)
            except (TypeError, ValueError):
                continue
    filtering -= LABEL_CEILINGS
    missing = [
        f'{path.name}:{node.lineno} services.{node.func.attr}'
        for path in UI_MODULES
        for node in ast.walk(ast.parse(path.read_text()))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == 'services'
        and node.func.attr in filtering
        and not any(kw.arg == 'max_tlp' for kw in node.keywords)
    ]
    assert len(filtering) > 100
    assert missing == [], f'pass max_tlp=ws.reader_limit (or a stricter limit): {missing}'
