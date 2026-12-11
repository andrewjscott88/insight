"""Compatibility projection of unchanged Elastic and Security Onion examples from catalog data."""

from .hunt_template_catalog import query_pairs

EQL_SYNTAX = 'https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax'
LUCENE_SYNTAX = 'https://www.elastic.co/docs/reference/query-languages/query-dsl/regexp-syntax'
ECS_PROCESS = 'https://www.elastic.co/docs/reference/ecs/ecs-process'
ECS_REGISTRY = 'https://www.elastic.co/docs/reference/ecs/ecs-registry'
ECS_DLL = 'https://www.elastic.co/docs/reference/ecs/ecs-dll'
ONION_HUNT = 'https://docs.securityonion.net/en/2.4/hunt.html'
ONION_OQL = 'https://docs.securityonion.net/en/2.4/dashboards.html#oql'


QUERY_PAIRS = query_pairs(('elastic-eql', 'security-onion'))
