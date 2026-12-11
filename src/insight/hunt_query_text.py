"""Compatibility projection of unchanged Defender and Splunk examples from the template catalog."""

from .hunt_template_catalog import query_pairs

QUERY_PAIRS = query_pairs(('kql', 'spl'))
