"""Application contracts for the narrowly patched, dependency-complete NiceGUI build."""

from __future__ import annotations

import importlib.util
import json
from datetime import UTC, date, datetime
from decimal import Decimal
from importlib import metadata
from typing import Any
from uuid import UUID

import nicegui
import pytest
from nicegui import core
from nicegui import json as nicegui_json
from packaging.requirements import Requirement


def test_regression_vulnerable_json_distribution_is_absent() -> None:
    """Regression: installing the supported framework brought unpatched orjson into every environment."""
    requirements = {Requirement(value).name for value in metadata.requires('nicegui') or ()}
    assert 'meteorjson' in requirements
    assert 'orjson' not in requirements
    with pytest.raises(metadata.PackageNotFoundError):
        metadata.version('orjson')
    assert importlib.util.find_spec('orjson') is None
    assert nicegui.__version__ == '3.19.0+insight.1'


@pytest.mark.parametrize(
    ('value', 'expected'),
    [
        (
            {'text': 'café 雪', 'values': [None, True, 0, 1.25]},
            {'text': 'café 雪', 'values': [None, True, 0, 1.25]},
        ),
        ({'amount': Decimal('1.25')}, {'amount': 1.25}),
        ({'date': date(2026, 12, 11)}, {'date': '2026-12-11'}),
        ({'time': datetime(2026, 12, 11, 14, tzinfo=UTC)}, {'time': '2026-12-11T14:00:00+00:00'}),
        ({1: 'first', None: 'empty'}, {'1': 'first', 'null': 'empty'}),
        ({'id': UUID(int=0)}, {'id': '00000000-0000-0000-0000-000000000000'}),
        ({'value': float('nan')}, {'value': None}),
        ({'value': float('inf')}, {'value': None}),
        ({'value': float('-inf')}, {'value': None}),
    ],
)
def test_regression_backport_preserves_application_json_values(value: Any, expected: Any) -> None:
    """Regression: replacing the JSON backend must preserve the framework's existing value conversions."""
    encoded = nicegui_json.dumps(value)
    assert isinstance(encoded, str)
    assert nicegui_json.loads(encoded) == expected
    response = nicegui_json.NiceGUIJSONResponse(value)
    assert response.media_type == 'application/json'
    assert json.loads(bytes(response.body)) == expected


def test_regression_custom_converter_and_socket_packet_round_trip() -> None:
    """Regression: custom values and non-ASCII element updates must survive the real Socket.IO codec."""

    class Reading:
        def __init__(self, value: int) -> None:
            self.value = value

    def convert(value: Reading) -> dict[str, int]:
        return {'reading': value.value}

    nicegui_json.register_type(Reading, convert)
    payload = ['update', {'text': 'snow 雪', 'value': Reading(7), 'decimal': Decimal('0.25')}]
    packet = core.sio.packet_class(data=payload)
    encoded = packet.encode()
    assert isinstance(encoded, str)
    decoded = core.sio.packet_class(encoded_packet=encoded)
    assert decoded.data == ['update', {'text': 'snow 雪', 'value': {'reading': 7}, 'decimal': 0.25}]


def test_regression_json_formatting_and_invalid_input_contracts() -> None:
    """Regression: socket separator and readable-output options must retain their established behavior."""
    value = {'b': 2, 'a': 1}
    assert nicegui_json.dumps(value, sort_keys=True, separators=(',', ':')) == '{"a":1,"b":2}'
    assert nicegui_json.dumps(value, sort_keys=True, indent=True) == '{\n  "a": 1,\n  "b": 2\n}'
    with pytest.raises(AssertionError, match='separators'):
        nicegui_json.dumps(value, separators=(';', ':'))
    with pytest.raises(json.JSONDecodeError):
        nicegui_json.loads('not JSON')
    with pytest.raises(TypeError):
        nicegui_json.dumps(object())
